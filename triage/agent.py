"""The triage agent: an Ollama tool-calling loop with hard limits and validated output.

Flow
----
1. Extract IOCs and build the prompt (alert fenced as untrusted data).
2. Loop: chat with tools -> run any tool calls -> send results back as ``tool``
   messages -> repeat. At most ``max_tool_calls`` calls and ``agent_timeout_seconds``.
3. Validate the final answer as :class:`AgentDecision`. If it fails, retry once with
   the validation error, using Ollama structured outputs (``format=<schema>``).
4. If anything still fails (model missing, timeout, bad JSON twice) return a
   "needs human review" fallback report, never an exception.
5. Assemble the :class:`TriageReport` from code-owned facts + the model's decision
   and log the full run to SQLite.
"""

from __future__ import annotations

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
from triage.ioc import extract_iocs
from triage.prompts import (
    FINAL_ANSWER_REMINDER,
    SYSTEM_PROMPT,
    build_user_message,
    find_injection_attempts,
)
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
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


class ChatClient(Protocol):
    """The subset of ``ollama.Client`` the agent uses (lets tests pass a fake)."""

    def chat(self, **kwargs: Any) -> Any: ...

    def show(self, model: str) -> Any: ...


EventCallback = Callable[[dict[str, Any]], None]


class AgentFailure(Exception):
    """The run cannot produce a model decision; a fallback report is returned instead."""


# ------------------------------------------------------------------------- helpers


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
    return str(exc)[:500]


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
        start = self._clock()
        deadline = start + self.settings.agent_timeout_seconds
        iocs = extract_iocs(alert, self.settings)
        tools = build_tools(self.service, alert_id, iocs)
        user_message, _ = build_user_message(alert, iocs)
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": SYSTEM_PROMPT.format(max_tool_calls=self.settings.max_tool_calls),
            },
            {"role": "user", "content": user_message},
        ]
        trace: list[ToolCallRecord] = []
        warnings: list[str] = []

        injection_fields = find_injection_attempts(alert)
        if injection_fields:
            warnings.append(
                "Possible prompt injection in alert field(s): "
                + ", ".join(injection_fields)
                + ". The agent was told to treat it as data; check the verdict."
            )

        model = self.settings.model
        needs_review = False
        try:
            model, think, model_warnings = resolve_model(self.client, self.settings)
            warnings.extend(model_warnings)
            self._emit({"type": "model", "model": model})
            decision = self._converse(model, think, messages, tools, trace, deadline, warnings)
        except AgentFailure as exc:
            decision, needs_review = fallback_decision(alert, str(exc)), True
        except Exception as exc:  # noqa: BLE001 - never crash the caller on LLM errors
            reason = f"LLM call failed ({type(exc).__name__}: {str(exc)[:200]})."
            decision, needs_review = fallback_decision(alert, reason), True

        self._canonicalise_mitre(decision, warnings)
        if injection_fields and decision.verdict == "benign":
            warnings.append(
                "The model chose 'benign' for an alert that contains injection-like text. "
                "Verify carefully."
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
        )
        self.store.save_run(report, alert, messages)
        return report

    def _canonicalise_mitre(self, decision: AgentDecision, warnings: list[str]) -> None:
        """Technique names are facts, so they come from the bundled data, not the model.
        A name that doesn't match its ID suggests the mapping itself is wrong: flag it."""
        for m in decision.mitre:
            canonical = self.service.mitre_name(m.id)
            if canonical is None or canonical == m.name:
                continue
            if m.name.strip().lower() not in canonical.lower():
                warnings.append(
                    f"MITRE {m.id}: the model called it '{m.name}', but {m.id} is "
                    f"'{canonical}'. Check that this mapping fits."
                )
            m.name = canonical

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
    ) -> AgentDecision:
        budget = self.settings.max_tool_calls
        while True:
            self._check_deadline(deadline)
            offer_tools = len(trace) < budget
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
                if len(trace) >= budget:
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

        if len(trace) >= budget:
            warnings.append(
                f"Tool-call budget ({budget}) reached; some indicators may be unchecked."
            )

        try:
            return parse_decision(content)
        except ValueError as first_error:
            # One retry: show the model what was wrong and force the schema.
            self._check_deadline(deadline)
            self._emit({"type": "retry", "reason": _error_for_model(first_error)[:300]})
            messages.append(
                {
                    "role": "user",
                    "content": f"Your answer was not valid: {_error_for_model(first_error)}. "
                    + FINAL_ANSWER_REMINDER,
                }
            )
            response = self._chat(
                model, messages, think, None, fmt=AgentDecision.model_json_schema()
            )
            messages.append(_assistant_dict(response.message))
            try:
                decision = parse_decision(response.message.content or "")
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
            "options": {"temperature": 0, "num_ctx": self.settings.num_ctx},
        }
        if tools:
            kwargs["tools"] = tools
        if think is not None:
            kwargs["think"] = think
        if fmt is not None:
            kwargs["format"] = fmt
        return self.client.chat(**kwargs)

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
