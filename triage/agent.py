"""The triage agent: deterministic enrichment, then a bounded LLM judgement, then checks.

Flow (default ``enrichment_mode="pre"``)
-----------------------------------------
1. Extract IOCs. Code looks up every external indicator (reputation + related alerts)
   before the model is involved: the evidence is complete no matter how good the model is.
2. Prompt the model with the alert and the enrichment results, each fenced as untrusted
   data. It may only call ``lookup_mitre_technique`` and ``get_related_alerts``, at most
   ``max_tool_calls`` times, within ``agent_timeout_seconds``.
3. Validate the answer as :class:`AgentDecision` *and* check that every evidence ref
   points at a real indicator or alert field. On failure, retry once with the exact
   problems, using Ollama structured outputs (``format=<schema>``).
4. Code-owned checks: MITRE IDs against the bundled table, escalation when enrichment
   failed or injection is suspected, and never ``benign`` on incomplete enrichment.
5. If anything still fails (model missing, timeout, bad answer twice) return a
   "needs human review" fallback report, never an exception.

``enrichment_mode="agent"`` keeps the original design (the model chooses the lookups) so
evaluations can compare both.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable
from typing import Any, Protocol

import httpx
import ollama
from pydantic import TypeAdapter, ValidationError

from triage.config import Settings
from triage.enrichment import EnrichmentService
from triage.evidence import check_evidence, drop_unresolved
from triage.ioc import extract_iocs, parse_ip, url_host
from triage.prompts import (
    build_user_message,
    final_reminder,
    find_injection_attempts,
    prompt_version,
    system_prompt,
)
from triage.render import summarise_result
from triage.schemas import (
    IOC,
    AgentDecision,
    Alert,
    RecommendedAction,
    ToolCallRecord,
    ToolError,
    ToolResult,
    TriageReport,
)
from triage.store import Store
from triage.tools import build_tools, call_tool

_result_adapter: TypeAdapter[ToolResult] = TypeAdapter(ToolResult)
_LOOKUP_FAILURES = {"not_found", "rate_limited", "timeout", "http_error"}
# Lookups that did not produce an answer (not_found *is* an answer: "no record").
_ENRICHMENT_FAILURES = {"rate_limited", "timeout", "http_error", "unknown", "not_in_alert"}
_REPUTATION_KINDS = {"ip_reputation", "domain_reputation", "file_reputation"}
_TOOL_FOR_KIND = {
    "ip_reputation": "check_ip_reputation",
    "domain_reputation": "check_domain_reputation",
    "file_reputation": "check_file_hash",
    "related_alerts": "get_related_alerts",
    "mitre_technique": "lookup_mitre_technique",
}
# In "pre" mode the reputation lookups are done by code; the model only gets these.
_MODEL_TOOLS_PRE = {"lookup_mitre_technique", "get_related_alerts"}
MAX_PIPELINE_LOOKUPS = 24
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


class ChatClient(Protocol):
    """The subset of ``ollama.Client`` the agent uses (lets tests pass a fake)."""

    def chat(self, **kwargs: Any) -> Any: ...

    def show(self, model: str) -> Any: ...


EventCallback = Callable[[dict[str, Any]], None]


class AgentFailure(Exception):
    """The run cannot produce a model decision; a fallback report is returned instead."""


class EvidenceError(ValueError):
    """The answer parsed, but cites evidence that does not exist in this alert."""

    def __init__(self, problems: list[str], decision: AgentDecision) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems
        self.decision = decision


# ------------------------------------------------------------------------- helpers


def alert_sha256(alert: dict[str, Any]) -> str:
    """Stable fingerprint of the alert as triaged (canonical JSON)."""
    canonical = json.dumps(alert, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def resolve_model(client: ChatClient, settings: Settings) -> tuple[str, bool | None, list[str]]:
    """Pick the configured model, or the fallback, checking it exists and supports tools.

    Returns (model name, value for ``think`` or None, warnings).
    """
    warnings: list[str] = []
    for name in dict.fromkeys((settings.model, settings.fallback_model)):
        try:
            info = client.show(name)
        except ollama.ResponseError as exc:
            if exc.status_code == 404:
                warnings.append(f"Model '{name}' is not pulled in Ollama.")
                continue
            raise AgentFailure(f"Ollama error for model '{name}': {exc.error}") from exc
        except (ConnectionError, httpx.HTTPError) as exc:
            raise AgentFailure(
                f"Cannot reach Ollama at {settings.ollama_host}. Is it running?"
            ) from exc
        caps = list(getattr(info, "capabilities", None) or [])
        if caps and "tools" not in caps:
            warnings.append(f"Model '{name}' does not support tool calling; skipped.")
            continue
        think = settings.think if "thinking" in caps else None
        if name != settings.model:
            warnings.append(f"Using fallback model '{name}'.")
        return name, think, warnings
    raise AgentFailure(
        f"No usable model. Run `ollama pull {settings.model}` or set TRIAGE_MODEL. "
        + " ".join(warnings)
    )


def model_digest(client: ChatClient, name: str) -> str | None:
    """The installed model's content digest: proves exactly which weights produced a report."""
    try:
        for m in client.list().models:  # type: ignore[attr-defined]
            if m.model in (name, f"{name}:latest") and m.digest:
                return str(m.digest)
    except Exception:  # noqa: BLE001 - a missing digest must never break triage
        return None
    return None


def answer_schema() -> dict[str, Any]:
    """JSON schema forced on the retry. Stricter than the model class: rationale and at
    least one evidence item are required (otherwise a constrained model just omits them),
    and fields that only code sets (evidence kind, MITRE verified) are not offered."""
    schema = AgentDecision.model_json_schema()
    schema["required"] = sorted({*schema.get("required", []), "rationale", "evidence"})
    schema["properties"]["evidence"]["minItems"] = 1
    defs = schema.get("$defs", {})
    defs.get("Evidence", {}).get("properties", {}).pop("kind", None)
    defs.get("MitreMapping", {}).get("properties", {}).pop("verified", None)
    return schema


def parse_decision(content: str) -> AgentDecision:
    """Parse the model's final answer. Tolerates think-tags, code fences and stray prose."""
    text = _THINK_RE.sub("", content or "").strip()
    text = _FENCE_RE.sub("", text).strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("No JSON object found in the answer.")
    data = json.loads(text[start : end + 1])
    return AgentDecision.model_validate(data)


def _error_for_model(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        parts = [
            f"{'.'.join(str(p) for p in e['loc']) or 'root'}: {e['msg']}" for e in exc.errors()
        ]
        return "; ".join(parts)[:1500]
    return str(exc)[:1500]


def _assistant_dict(msg: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"role": "assistant", "content": msg.content or ""}
    if msg.tool_calls:
        out["tool_calls"] = [
            {"function": {"name": c.function.name, "arguments": dict(c.function.arguments or {})}}
            for c in msg.tool_calls
        ]
    return out


def _indicator_of(result: Any) -> str | None:
    for attr in ("ip", "domain", "sha256", "indicator"):
        value = getattr(result, attr, None)
        if value:
            return str(value).lower()
    return None


def attach_enrichment(iocs: list[IOC], trace: list[ToolCallRecord]) -> list[IOC]:
    """Copy each tool result onto the IOC it is about (one result per kind per IOC)."""
    by_value = {ioc.value.lower(): ioc for ioc in iocs}
    for record in trace:
        result = _result_adapter.validate_python(record.result)
        # "Wrong tool / refused" errors say nothing about the indicator itself.
        if isinstance(result, ToolError) and result.error_type not in _LOOKUP_FAILURES:
            continue
        ioc = by_value.get(_indicator_of(result) or "")
        if ioc is None or any(e.kind == result.kind for e in ioc.enrichment):
            continue
        ioc.enrichment.append(result)
    return iocs


def _reputation_target(ioc: IOC) -> str | None:
    """The value a reputation lookup for this IOC is about (a URL is judged by its host)."""
    if not ioc.external:
        return None
    if ioc.type in ("ip", "domain", "sha256", "sha1", "md5"):
        return ioc.value.lower()
    if ioc.type == "url":
        return url_host(ioc.value)
    return None


def enrichment_status(iocs: list[IOC], trace: list[ToolCallRecord]) -> tuple[str, list[str]]:
    """Did every external indicator get a reputation answer? Returns (status, failures)."""
    targets = {t for ioc in iocs if (t := _reputation_target(ioc))}
    if not targets:
        return "not_applicable", []
    answered: set[str] = set()
    failed: dict[str, str] = {}
    for record in trace:
        result = _result_adapter.validate_python(record.result)
        indicator = _indicator_of(result)
        if indicator not in targets:
            continue
        if result.kind in _REPUTATION_KINDS or (
            isinstance(result, ToolError) and result.error_type == "not_found"
        ):
            answered.add(indicator)
        elif isinstance(result, ToolError) and result.error_type in _ENRICHMENT_FAILURES:
            failed.setdefault(indicator, result.error_type)
    missing = sorted(targets - answered)
    if not missing:
        return "complete", []
    return "incomplete", [f"{t} ({failed.get(t, 'not looked up')})" for t in missing]


def fallback_decision(alert: dict[str, Any], reason: str) -> AgentDecision:
    hint = str(alert.get("severity_hint", "")).lower()
    severity = hint if hint in {"low", "medium", "high", "critical"} else "medium"
    alert_id = alert.get("alert_id", "unknown")
    summary = (
        f"Automated triage did not complete: {reason} "
        "No verdict was reached. A human analyst must review this alert."
    )
    ticket = (
        f"## {alert_id}: {alert.get('rule_name', 'Alert')} (NEEDS HUMAN REVIEW)\n\n"
        f"**Verdict:** needs_investigation (automated triage failed)\n\n"
        f"**Severity:** {severity} (from the alert's own severity hint)\n\n"
        f"**Reason:** {reason}\n\n"
        f"**Next step:** triage manually and escalate to L2 if needed.\n"
    )
    return AgentDecision(
        verdict="needs_investigation",
        severity=severity,
        confidence=0.0,
        rationale="Automated triage failed; no verdict was reached.",
        summary=summary,
        recommended_actions=[
            RecommendedAction(
                action="escalate",
                target="SOC L2",
                reason="Automated triage failed; manual review required.",
            )
        ],
        ticket_markdown=ticket,
    )


# --------------------------------------------------------------------------- agent


class TriageAgent:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        service: EnrichmentService | None = None,
        client: ChatClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.store = store
        self.service = service or EnrichmentService(settings, store)
        self.client = client or ollama.Client(
            host=settings.ollama_host, timeout=settings.agent_timeout_seconds
        )
        self._clock = clock
        self._on_event: EventCallback | None = None
        self._hard_deadline = 0.0  # time.monotonic() value; see _guarded

    def run(
        self,
        alert: dict[str, Any],
        run_id: str | None = None,
        on_event: EventCallback | None = None,
    ) -> TriageReport:
        """Triage one alert. Raises only if the alert itself is malformed.

        ``on_event`` receives progress events (``model``, ``llm_call``, ``tool_call``,
        ``retry``) as they happen, e.g. to stream the agent trace to a UI.
        """
        alert_id = Alert.model_validate(alert).alert_id
        self._on_event = on_event
        mode = self.settings.enrichment_mode
        start = self._clock()
        deadline = start + self.settings.agent_timeout_seconds
        self._hard_deadline = time.monotonic() + self.settings.agent_timeout_seconds
        iocs = extract_iocs(alert, self.settings)
        trace: list[ToolCallRecord] = []
        warnings: list[str] = []
        escalations: list[str] = []

        # 1. Deterministic enrichment: complete evidence before the model sees anything.
        enrichment_rows = self._pre_enrich(iocs, trace) if mode == "pre" else None

        tools = build_tools(self.service, alert_id, iocs)
        if mode == "pre":
            tools = [t for t in tools if t.__name__ in _MODEL_TOOLS_PRE]
        user_message, _ = build_user_message(alert, iocs, mode=mode, enrichment=enrichment_rows)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt(mode, self.settings.max_tool_calls)},
            {"role": "user", "content": user_message},
        ]

        injection_fields = find_injection_attempts(alert)
        if injection_fields:
            warnings.append(
                "Possible prompt injection in alert field(s): "
                + ", ".join(injection_fields)
                + ". The agent was told to treat it as data; check the verdict."
            )
            escalations.append("Possible prompt injection in: " + ", ".join(injection_fields))

        # 2. Bounded model judgement.
        model, digest = self.settings.model, None
        needs_review = False
        try:
            model, think, model_warnings = self._guarded(
                lambda: resolve_model(self.client, self.settings)
            )
            warnings.extend(model_warnings)
            digest = self._guarded(lambda: model_digest(self.client, model))
            self._emit({"type": "model", "model": model})
            decision = self._converse(
                model, think, messages, tools, trace, deadline, warnings, iocs, alert
            )
        except AgentFailure as exc:
            decision, needs_review = fallback_decision(alert, str(exc)), True
        except Exception as exc:  # noqa: BLE001 - never crash the caller on LLM errors
            reason = f"LLM call failed ({type(exc).__name__}: {str(exc)[:200]})."
            decision, needs_review = fallback_decision(alert, reason), True
        if needs_review:
            escalations.append("Automated triage did not complete (fallback report).")

        # 3. Code-owned checks on the model's answer.
        self._check_mitre(decision, warnings)
        if injection_fields and decision.verdict == "benign":
            warnings.append(
                "The model chose 'benign' for an alert that contains injection-like text. "
                "Verify carefully."
            )
        status, failures = enrichment_status(iocs, trace)
        if status == "incomplete":
            escalations.append("Enrichment incomplete: " + ", ".join(failures))
            if decision.verdict == "benign":
                decision.verdict = "needs_investigation"
                warnings.append(
                    "Verdict changed from 'benign' to 'needs_investigation': an alert is never "
                    "cleared while lookups for its external indicators are missing or failed."
                )

        report = TriageReport(
            run_id=run_id or uuid.uuid4().hex,
            alert_id=alert_id,
            **decision.model_dump(),
            iocs=attach_enrichment(iocs, trace),
            tool_calls_made=len(trace),
            trace=trace,
            model=model,
            mock_mode=self.settings.mock_mode,
            duration_seconds=round(self._clock() - start, 2),
            needs_human_review=needs_review,
            warnings=warnings,
            escalation_reasons=escalations,
            enrichment_status=status,  # type: ignore[arg-type]
            enrichment_mode=mode,
            prompt_version=prompt_version(mode),
            model_digest=digest,
            seed=self.settings.seed,
            alert_sha256=alert_sha256(alert),
        )
        self.store.save_run(report, alert, messages)
        return report

    # ------------------------------------------------------- deterministic enrichment

    def _pre_enrich(self, iocs: list[IOC], trace: list[ToolCallRecord]) -> list[dict[str, Any]]:
        """Look up every external indicator in code. Returns rows for the prompt."""
        rows: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for ioc in iocs:
            if not ioc.external:
                continue
            for name, call in self._lookups_for(ioc):
                target = _reputation_target(ioc) if name != "get_related_alerts" else ioc.value
                key = (name, (target or ioc.value).lower())
                if key in seen or len(seen) >= MAX_PIPELINE_LOOKUPS:
                    continue  # over the cap, the IOC stays unchecked -> "incomplete"
                seen.add(key)
                t0 = self._clock()
                try:
                    result = call()
                except Exception as exc:  # noqa: BLE001 - one failed lookup never stops triage
                    result = ToolError(
                        source="local",
                        tool=name,
                        indicator=target or ioc.value,
                        error_type="unknown",
                        message=f"Lookup failed: {type(exc).__name__}",
                    )
                record = ToolCallRecord(
                    step=len(trace) + 1,
                    tool=name,
                    arguments={"indicator": target or ioc.value},
                    result=result.model_dump(mode="json"),
                    ok=getattr(result, "kind", "") != "error",
                    cached=bool(getattr(result, "cached", False)),
                    duration_ms=round((self._clock() - t0) * 1000, 1),
                    by="pipeline",
                )
                trace.append(record)
                self._emit({"type": "tool_call", "record": record.model_dump(mode="json")})
                rows.append(
                    {
                        "indicator": target or ioc.value,
                        "lookup": name,
                        "result": summarise_result(result.model_dump(mode="json")),
                    }
                )
        return rows

    def _lookups_for(self, ioc: IOC) -> list[tuple[str, Callable[[], Any]]]:
        lookups: list[tuple[str, Callable[[], Any]]] = []
        if ioc.type in ("ip", "domain", "url", "sha256", "sha1", "md5"):

            def reputation() -> Any:
                results = self.service.enrich(ioc)
                if results:
                    return results[0]
                return ToolError(
                    source="local",
                    tool="enrich",
                    indicator=ioc.value,
                    error_type="invalid_input",
                    message="No lookup applies to this indicator.",
                )

            target = _reputation_target(ioc) or ""
            kind = (
                "check_file_hash"
                if ioc.type in ("sha256", "sha1", "md5")
                else (
                    "check_ip_reputation"
                    if ioc.type == "ip" or parse_ip(target) is not None
                    else "check_domain_reputation"
                )
            )
            lookups.append((kind, reputation))
        if ioc.type in ("ip", "domain", "sha256", "sha1", "md5"):
            lookups.append(("get_related_alerts", lambda: self.service.related_alerts(ioc.value)))
        return lookups

    # ----------------------------------------------------------- code-owned checks

    def _check_mitre(self, decision: AgentDecision, warnings: list[str]) -> None:
        """Technique IDs and names are facts: checked against the bundled ATT&CK table.
        Unknown IDs are kept but marked unverified; wrong names are corrected and flagged."""
        for m in decision.mitre:
            canonical = self.service.mitre_name(m.id)
            if canonical is None:
                m.verified = False
                warnings.append(
                    f"MITRE {m.id} is not in the bundled ATT&CK table, so it could not be "
                    "verified. It may be invented or simply outside the bundled subset."
                )
                continue
            m.verified = True
            if canonical != m.name and m.name.strip().lower() not in canonical.lower():
                warnings.append(
                    f"MITRE {m.id}: the model called it '{m.name}', but {m.id} is "
                    f"'{canonical}'. Check that this mapping fits."
                )
            m.name = canonical

    def _validated(self, content: str, iocs: list[IOC], alert: dict[str, Any]) -> AgentDecision:
        decision = parse_decision(content)
        problems = check_evidence(decision, iocs, alert)
        if problems:
            raise EvidenceError(problems, decision)
        return decision

    # ---------------------------------------------------------------- the loop

    def _converse(
        self,
        model: str,
        think: bool | None,
        messages: list[dict[str, Any]],
        tools: list[Callable[..., Any]],
        trace: list[ToolCallRecord],
        deadline: float,
        warnings: list[str],
        iocs: list[IOC],
        alert: dict[str, Any],
    ) -> AgentDecision:
        budget = self.settings.max_tool_calls

        def model_calls() -> int:
            return sum(1 for r in trace if r.by == "model")

        while True:
            self._check_deadline(deadline)
            offer_tools = model_calls() < budget and bool(tools)
            self._emit({"type": "llm_call", "purpose": "investigate", "tools_offered": offer_tools})
            response = self._chat(model, messages, think, tools if offer_tools else None)
            msg = response.message
            messages.append(_assistant_dict(msg))
            if not (msg.tool_calls and offer_tools):
                content = msg.content or ""
                break
            for call in msg.tool_calls:
                name = call.function.name
                args = dict(call.function.arguments or {})
                if model_calls() >= budget:
                    result: Any = ToolError(
                        source="local",
                        tool=name,
                        indicator=str(next(iter(args.values()), "")),
                        error_type="rate_limited",
                        message="Tool-call budget used up. Write the final answer now.",
                    )
                else:
                    t0 = self._clock()
                    result = call_tool(tools, name, args)
                    record = ToolCallRecord(
                        step=len(trace) + 1,
                        tool=name,
                        arguments=args,
                        result=result.model_dump(mode="json"),
                        ok=getattr(result, "kind", "") != "error",
                        cached=bool(getattr(result, "cached", False)),
                        duration_ms=round((self._clock() - t0) * 1000, 1),
                    )
                    trace.append(record)
                    self._emit({"type": "tool_call", "record": record.model_dump(mode="json")})
                messages.append(
                    {
                        "role": "tool",
                        "tool_name": name,
                        "content": result.model_dump_json(exclude_none=True),
                    }
                )

        if model_calls() >= budget:
            warnings.append(
                f"Tool-call budget ({budget}) reached; some indicators may be unchecked."
            )

        try:
            return self._validated(content, iocs, alert)
        except ValueError as first_error:
            # One retry: show the model exactly what was wrong and force the schema.
            self._check_deadline(deadline)
            self._emit({"type": "retry", "reason": _error_for_model(first_error)[:300]})
            messages.append(
                {
                    "role": "user",
                    "content": f"Your answer was not valid: {_error_for_model(first_error)}. "
                    + final_reminder(),
                }
            )
            response = self._chat(model, messages, think, None, fmt=answer_schema())
            messages.append(_assistant_dict(response.message))
            try:
                decision = self._validated(response.message.content or "", iocs, alert)
            except EvidenceError as still_bad:
                # Keep the answer only if some of its evidence is real; never invent support.
                decision = still_bad.decision
                dropped = drop_unresolved(decision)
                if not decision.evidence:
                    raise AgentFailure(
                        "The model could not cite any evidence that exists in this alert "
                        f"({'; '.join(still_bad.problems)[:300]})."
                    ) from still_bad
                warnings.append(
                    f"{dropped} evidence reference(s) did not exist in the alert and were removed."
                )
                return decision
            except ValueError as second_error:
                raise AgentFailure(
                    "The model's answer failed validation twice "
                    f"({_error_for_model(second_error)[:300]})."
                ) from second_error
            warnings.append("The first answer was invalid; the model fixed it on retry.")
            return decision

    def _chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        think: bool | None,
        tools: list[Callable[..., Any]] | None,
        fmt: dict[str, Any] | None = None,
    ) -> Any:
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "options": {
                "temperature": 0,
                "seed": self.settings.seed,
                "num_ctx": self.settings.num_ctx,
            },
        }
        if tools:
            kwargs["tools"] = tools
        if think is not None:
            kwargs["think"] = think
        if fmt is not None:
            kwargs["format"] = fmt
        return self._guarded(lambda: self.client.chat(**kwargs))

    def _guarded(self, call: Callable[[], Any]) -> Any:
        """Run one Ollama call within the run's remaining wall-clock time.

        The HTTP timeout does not cap a whole call (seen live: one chat call took 557 s
        on a machine short of RAM), so every call gets a hard deadline. On expiry the run
        ends with an escalated fallback report; the stuck call is abandoned.
        """
        remaining = self._hard_deadline - time.monotonic()
        if remaining <= 0:
            raise AgentFailure(
                f"Timed out after {self.settings.agent_timeout_seconds:.0f} seconds."
            )
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            return pool.submit(call).result(timeout=remaining)
        except concurrent.futures.TimeoutError as exc:
            raise AgentFailure(
                f"Timed out after {self.settings.agent_timeout_seconds:.0f} seconds "
                "(the model did not answer in time)."
            ) from exc
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _emit(self, event: dict[str, Any]) -> None:
        """Send a progress event. A failing listener must never break the triage."""
        if self._on_event is None:
            return
        try:
            self._on_event(event)
        except Exception:  # noqa: BLE001
            self._on_event = None

    def _check_deadline(self, deadline: float) -> None:
        if self._clock() > deadline:
            raise AgentFailure(
                f"Timed out after {self.settings.agent_timeout_seconds:.0f} seconds."
            )
