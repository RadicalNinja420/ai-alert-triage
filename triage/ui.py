"""Streamlit UI: ``python -m triage ui`` (or ``streamlit run triage/ui.py``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import ollama
import streamlit as st
from pydantic import ValidationError

from triage.agent import TriageAgent
from triage.config import Settings, load_settings
from triage.enrichment import EnrichmentService
from triage.render import default_model_index, summarise_result
from triage.schemas import ApprovalDecision, TriageReport
from triage.store import Store

VERDICT_COLOR = {"true_positive": "red", "benign": "green", "needs_investigation": "orange"}
VERDICT_LABEL = {
    "true_positive": "True positive",
    "benign": "Benign",
    "needs_investigation": "Needs investigation",
}
SEVERITY_COLOR = {"low": "green", "medium": "orange", "high": "red", "critical": "violet"}
ACTION_LABEL = {
    "block_ip": "Block IP",
    "block_domain": "Block domain",
    "block_url": "Block URL",
    "quarantine_file": "Quarantine file",
    "isolate_host": "Isolate host",
    "disable_account": "Disable account",
    "reset_password": "Reset password",
    "escalate": "Escalate",
    "monitor": "Monitor",
    "close_as_benign": "Close as benign",
}


# ----------------------------------------------------------------- cached resources


@st.cache_resource
def get_store(db_path: str) -> Store:
    return Store(Path(db_path))


@st.cache_resource
def get_service(db_path: str, mock: bool) -> EnrichmentService:
    """One service per mode, so the VirusTotal rate limiter is shared across reruns."""
    settings = load_settings().with_mock(mock)
    return EnrichmentService(settings, get_store(db_path))


@st.cache_data(ttl=300, show_spinner=False)
def tool_models(host: str) -> list[str]:
    """Installed Ollama models that support tool calling (empty if Ollama is down).
    Cached for 5 minutes: listing calls `show` per model, too slow for every rerun."""
    try:
        client = ollama.Client(host=host, timeout=5)
        names = [m.model for m in client.list().models if m.model]
        return [n for n in names if "tools" in (client.show(n).capabilities or [])]
    except Exception:  # noqa: BLE001 - any failure just means "no models to offer"
        return []


def list_samples(samples_dir: Path) -> dict[str, dict[str, Any]]:
    samples = {}
    for path in sorted(samples_dir.glob("*.json")):
        if path.name == "labels.json":
            continue
        try:
            samples[path.name] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return samples


# ------------------------------------------------------------------------ left panel


def alert_picker(settings: Settings, store: Store) -> dict[str, Any] | None:
    source = st.radio(
        "Alert source", ["Sample alert", "Paste JSON", "Past run"], horizontal=True, key="source"
    )
    alert: dict[str, Any] | None = None

    if source == "Sample alert":
        samples = list_samples(settings.samples_dir)
        name = st.selectbox(
            "Sample",
            list(samples),
            format_func=lambda n: f"{samples[n]['alert_id']} - {samples[n]['rule_name']}",
            key="sample",
        )
        alert = samples.get(name) if name else None

    elif source == "Paste JSON":
        raw = st.text_area("Alert JSON", height=220, key="pasted", placeholder='{"alert_id": ...}')
        if raw.strip():
            try:
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ValueError("the alert must be a JSON object")
                alert = parsed
            except ValueError as exc:
                st.error(f"Not valid JSON: {exc}")

    else:
        runs = store.list_runs(50)
        if not runs:
            st.info("No logged runs yet.")
            return None
        by_id = {r["run_id"]: r for r in runs}
        run_id = st.selectbox(
            "Logged run",
            list(by_id),
            format_func=lambda r: (
                f"{by_id[r]['created_at'][:16].replace('T', ' ')}  {by_id[r]['alert_id']}  "
                f"{by_id[r]['verdict']}  ({by_id[r]['model']})"
            ),
            key="past_run",
        )
        if st.button("Load run (no LLM)", key="load_run", width="stretch"):
            data = store.get_run(run_id)
            if data:
                st.session_state["report"] = data["report"]
                st.session_state["alert"] = data["alert"]
        return None

    if alert is not None:
        with st.expander("Alert data", expanded=False):
            st.json(alert)
    return alert


def run_controls(settings: Settings) -> tuple[bool, str | None, str]:
    keys_present = bool(settings.abuseipdb_api_key and settings.virustotal_api_key)
    mock = st.toggle(
        "Mock enrichment (canned fixtures)",
        value=True,
        disabled=not keys_present,
        key="mock",
        help="Uses fixtures/ instead of AbuseIPDB and VirusTotal.",
    )
    if not keys_present:
        st.caption("No API keys in `.env`, so mock mode is on.")
        mock = True

    models = tool_models(settings.ollama_host)
    if models:
        model = st.selectbox(
            "Model (Ollama)",
            models,
            index=default_model_index(models, (settings.model, settings.fallback_model)),
            key="model",
        )
    else:
        st.error(
            f"No tool-capable models found at {settings.ollama_host}. "
            f"Start Ollama and run `ollama pull {settings.model}`."
        )
        model = None

    analyst = st.text_input("Analyst name", value="analyst", key="analyst").strip()
    return mock, model, analyst


def run_agent(alert: dict[str, Any], settings: Settings, mock: bool, model: str) -> None:
    run_settings = settings.with_mock(mock).with_model(model)
    store = get_store(str(settings.db_path))
    agent = TriageAgent(run_settings, store, service=get_service(str(settings.db_path), mock))
    with st.status(f"Triaging with {model}...", expanded=False) as status:
        try:
            report = agent.run(alert)
        except ValidationError as exc:
            status.update(label="Not a valid alert", state="error")
            st.error(f"Not a valid alert: {exc.errors()[0]['loc']} {exc.errors()[0]['msg']}")
            return
        status.update(
            label=f"Done in {report.duration_seconds:.1f}s, {report.tool_calls_made} tool calls",
            state="error" if report.needs_human_review else "complete",
        )
    st.session_state["report"] = report
    st.session_state["alert"] = alert


# ----------------------------------------------------------------------- right panel


def render_header(report: TriageReport) -> None:
    if report.needs_human_review:
        st.error("Automated triage did not complete. This report needs human review.")
    st.badge(
        VERDICT_LABEL[report.verdict],
        color=VERDICT_COLOR[report.verdict],
        icon=":material/gpp_maybe:",
    )
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Severity", report.severity.capitalize())
    c2.metric("Confidence", f"{report.confidence:.0%}")
    c3.metric("Tool calls", report.tool_calls_made)
    c4.metric("Time", f"{report.duration_seconds:.1f}s")
    st.caption(
        f"{report.alert_id} · model `{report.model}` · "
        f"{'mock' if report.mock_mode else 'live'} enrichment · run `{report.run_id[:12]}`"
    )
    for warning in report.warnings:
        st.warning(warning, icon=":material/warning:")
    st.markdown(report.summary)

    d1, d2 = st.columns(2)
    d1.download_button(
        "Download ticket (.md)",
        report.ticket_markdown,
        file_name=f"{report.alert_id}_ticket.md",
        mime="text/markdown",
        width="stretch",
        key="dl_ticket",
    )
    d2.download_button(
        "Download report (.json)",
        report.model_dump_json(indent=2),
        file_name=f"{report.alert_id}_report.json",
        mime="application/json",
        width="stretch",
        key="dl_report",
    )


def render_approval_queue(report: TriageReport, store: Store, analyst: str) -> None:
    st.subheader("Approval queue")
    st.caption(
        "The agent can only propose. Nothing is executed: approving or rejecting records "
        "your decision, with a timestamp, in the audit log."
    )
    if not report.recommended_actions:
        st.info("No actions proposed.")
        return
    decisions = store.current_decisions(report.run_id)
    for i, action in enumerate(report.recommended_actions):
        key = f"{report.run_id}-{i}"
        current = decisions.get(i)
        with st.container(border=True):
            left, right = st.columns([3, 1])
            left.markdown(
                f"**{ACTION_LABEL.get(action.action, action.action)}** → `{action.target}`  \n"
                f"{action.reason}"
            )
            if current is None:
                right.badge("Pending", color="gray")
            else:
                right.badge(
                    current.decision.capitalize(),
                    color="green" if current.decision == "approved" else "red",
                )
                right.caption(
                    f"by {current.analyst}, {current.decided_at:%Y-%m-%d %H:%M} UTC"
                    + (f"  \n“{current.note}”" if current.note else "")
                )
            note = st.text_input("Note", key=f"note-{key}", placeholder="Optional note")
            b1, b2 = st.columns(2)
            choice = None
            if b1.button("Approve", key=f"approve-{key}", width="stretch", type="primary"):
                choice = "approved"
            if b2.button("Reject", key=f"reject-{key}", width="stretch"):
                choice = "rejected"
            if choice:
                if not analyst:
                    st.error("Enter your analyst name first.")
                else:
                    store.record_decision(
                        ApprovalDecision(
                            run_id=report.run_id,
                            alert_id=report.alert_id,
                            action_index=i,
                            action=action,
                            decision=choice,
                            note=note.strip(),
                            analyst=analyst,
                        )
                    )
                    st.toast(f"{choice.capitalize()}: {action.action} {action.target}")
                    st.rerun()


def render_details(report: TriageReport, store: Store) -> None:
    tabs = st.tabs(["Indicators", "MITRE ATT&CK", "Agent trace", "Ticket", "Audit log", "JSON"])

    with tabs[0]:
        rows = [
            {
                "type": ioc.type,
                "value": ioc.value,
                "sent out": "yes" if ioc.external else "never",
                "enrichment": "; ".join(summarise_result(e.model_dump()) for e in ioc.enrichment)
                or "-",
            }
            for ioc in report.iocs
        ]
        st.dataframe(rows, width="stretch", hide_index=True)
        st.caption(
            "Only rows marked “sent out: yes” may be looked up externally, and only if they "
            "appear in this alert. Everything else stays on this machine."
        )

    with tabs[1]:
        if report.mitre:
            st.dataframe(
                [
                    {
                        "id": m.id,
                        "name": m.name,
                        "why": m.why,
                        "link": f"https://attack.mitre.org/techniques/{m.id.replace('.', '/')}/",
                    }
                    for m in report.mitre
                ],
                column_config={"link": st.column_config.LinkColumn("link", display_text="open")},
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No techniques mapped.")

    with tabs[2]:
        if not report.trace:
            st.info("The agent made no tool calls.")
        for rec in report.trace:
            args = ", ".join(f"{k}={v}" for k, v in rec.arguments.items())
            flags = (" · cache" if rec.cached else "") + ("" if rec.ok else " · error")
            title = f"{rec.step}. {rec.tool}({args}): {summarise_result(rec.result)}{flags}"
            with st.expander(title):
                st.caption(f"{rec.duration_ms:.0f} ms · source `{rec.result.get('source')}`")
                st.json(rec.result)

    with tabs[3]:
        st.markdown(report.ticket_markdown)
        with st.expander("Copy as Markdown"):
            st.code(report.ticket_markdown, language="markdown")

    with tabs[4]:
        log = store.audit_log(run_id=report.run_id)
        if log:
            st.dataframe(
                [
                    {
                        "when (UTC)": d.decided_at.strftime("%Y-%m-%d %H:%M:%S"),
                        "analyst": d.analyst,
                        "decision": d.decision,
                        "action": d.action.action,
                        "target": d.action.target,
                        "note": d.note,
                    }
                    for d in log
                ],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No decisions recorded for this run yet.")

    with tabs[5]:
        st.json(report.model_dump(mode="json"), expanded=False)


# ------------------------------------------------------------------------------ page


def main() -> None:
    st.set_page_config(page_title="AI Alert Triage", page_icon=":material/shield:", layout="wide")
    settings = load_settings()
    store = get_store(str(settings.db_path))

    st.title("AI Alert Triage Agent")
    st.info(
        "Runs locally. Only public indicators are sent for enrichment. "
        "The agent proposes; a human approves.",
        icon=":material/lock:",
    )

    # Deep link: ?run=<id or unique prefix> opens a logged run without calling the LLM.
    linked = st.query_params.get("run")
    if linked and st.session_state.get("linked_run") != linked:
        st.session_state["linked_run"] = linked
        data = store.get_run(linked)
        if data:
            st.session_state["report"] = data["report"]
            st.session_state["alert"] = data["alert"]
        else:
            st.warning(f"No unique logged run matches `{linked}`.")

    left, right = st.columns([1, 2], gap="large")
    with left:
        alert = alert_picker(settings, store)
        st.divider()
        mock, model, analyst = run_controls(settings)
        if st.session_state.get("source") != "Past run" and st.button(
            "Run triage",
            type="primary",
            width="stretch",
            disabled=alert is None or model is None,
            key="run",
        ):
            run_agent(alert, settings, mock, model)

    with right:
        report: TriageReport | None = st.session_state.get("report")
        if report is None:
            st.markdown("#### No report yet")
            st.caption("Pick an alert on the left and run triage, or load a past run.")
            return
        # Keep the URL pointing at the report on screen, so it can be bookmarked.
        if st.query_params.get("run") != report.run_id[:12]:
            st.query_params["run"] = report.run_id[:12]
            st.session_state["linked_run"] = report.run_id[:12]
        render_header(report)
        st.divider()
        render_approval_queue(report, store, analyst)
        st.divider()
        render_details(report, store)


main()
