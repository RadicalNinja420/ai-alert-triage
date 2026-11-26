"""UI tests with Streamlit's headless AppTest (no browser, no Ollama)."""

from __future__ import annotations

import pytest
from streamlit.testing.v1 import AppTest

from tests.conftest import load_sample
from tests.test_agent import GOOD, FakeClient, reply
from triage.agent import TriageAgent
from triage.config import PROJECT_ROOT
from triage.schemas import ApprovalDecision, RecommendedAction
from triage.store import Store

UI = str(PROJECT_ROOT / "triage" / "ui.py")


@pytest.fixture
def ui_env(monkeypatch, settings):
    monkeypatch.setenv("TRIAGE_DB_PATH", str(settings.db_path))
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # nothing listens: no models
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    return settings


@pytest.fixture
def logged_report(ui_env, mock_service):
    import json

    store = Store(ui_env.db_path)
    agent = TriageAgent(
        ui_env, store, service=mock_service, client=FakeClient([reply(json.dumps(GOOD))])
    )
    report = agent.run(load_sample("01"))
    store.close()
    return report


def make_app() -> AppTest:
    return AppTest.from_file(UI, default_timeout=30)


def test_empty_state_and_local_only_note(ui_env):
    at = make_app().run()
    assert not at.exception
    assert any("Runs locally" in i.value for i in at.info)
    assert any("No report yet" in m.value for m in at.markdown)
    # Ollama unreachable -> clear message and the run button is disabled
    assert any("No tool-capable models" in e.value for e in at.error)
    assert at.button(key="run").disabled
    # mock mode is forced when keys are missing
    assert at.toggle(key="mock").disabled


def test_report_renders(ui_env, logged_report):
    at = make_app()
    at.session_state["report"] = logged_report
    at.run()
    assert not at.exception
    assert [m.label for m in at.metric] == ["Severity", "Confidence", "Tool calls", "Time"]
    assert at.metric[0].value == "High"
    assert [t.label for t in at.tabs] == [
        "Indicators", "MITRE ATT&CK", "Agent trace", "Ticket", "Audit log", "JSON",
    ]  # fmt: skip
    assert at.button(key=f"approve-{logged_report.run_id}-0")
    assert at.button(key=f"reject-{logged_report.run_id}-1")


def test_approve_and_reject_are_logged(ui_env, logged_report):
    at = make_app()
    at.session_state["report"] = logged_report
    at.run()
    run_id = logged_report.run_id

    at.text_input(key="analyst").input("r.analyst")
    at.text_input(key=f"note-{run_id}-0").input("confirmed malicious")
    at.button(key=f"approve-{run_id}-0").click().run()
    at.button(key=f"reject-{run_id}-1").click().run()
    assert not at.exception

    store = Store(ui_env.db_path)
    current = store.current_decisions(run_id)
    assert current[0].decision == "approved"
    assert current[0].note == "confirmed malicious"
    assert current[0].analyst == "r.analyst"
    assert current[1].decision == "rejected"

    # changing your mind appends to the log; it never rewrites history
    at.button(key=f"approve-{run_id}-1").click().run()
    history = store.audit_log(run_id=run_id, newest_first=False)
    assert [d.decision for d in history] == ["approved", "rejected", "approved"]
    assert store.current_decisions(run_id)[1].decision == "approved"
    store.close()


def test_past_run_loads_without_llm(ui_env, logged_report):
    at = make_app().run()
    at.radio(key="source").set_value("Past run").run()
    at.selectbox(key="past_run").select(logged_report.run_id).run()
    at.button(key="load_run").click().run()
    assert not at.exception
    assert at.session_state["report"].run_id == logged_report.run_id
    assert at.button(key=f"approve-{logged_report.run_id}-0")


def test_store_rejects_decisions_for_unproposed_actions(ui_env, logged_report):
    store = Store(ui_env.db_path)
    fake = RecommendedAction(action="disable_account", target="ceo", reason="no")
    with pytest.raises(ValueError):
        store.record_decision(
            ApprovalDecision(
                run_id=logged_report.run_id,
                alert_id="ALR-1001",
                action_index=0,
                action=fake,
                decision="approved",
            )
        )
    with pytest.raises(ValueError):
        store.record_decision(
            ApprovalDecision(
                run_id="nope",
                alert_id="ALR-1001",
                action_index=0,
                action=logged_report.recommended_actions[0],
                decision="approved",
            )
        )
    assert store.audit_log() == []
    store.close()


@pytest.mark.parametrize(
    ("models", "expected"),
    [
        (["deepseek-r1:1.5b", "qwen3:1.7b"], "qwen3:1.7b"),  # family match
        (["qwen3:1.7b", "qwen3:latest"], "qwen3:latest"),  # exact beats family
        (["deepseek-r1:1.5b", "llama3.1:8b"], "llama3.1:8b"),  # fallback family
        (["deepseek-r1:1.5b", "phi4-mini:latest"], "deepseek-r1:1.5b"),  # nothing: first
        (["qwen3.5:4b", "qwen3:4b"], "qwen3:4b"),  # "qwen3.5" is a different family
    ],
)
def test_default_model_choice(models, expected):
    from triage.render import default_model_index

    assert models[default_model_index(models, ("qwen3", "llama3.1"))] == expected


def test_run_link_opens_logged_run(ui_env, logged_report):
    at = make_app()
    at.query_params["run"] = logged_report.run_id[:10]
    at.run()
    assert not at.exception
    assert at.session_state["report"].run_id == logged_report.run_id
    assert at.query_params["run"] == logged_report.run_id[:12]


def test_unknown_run_link_warns(ui_env):
    at = make_app()
    at.query_params["run"] = "doesnotexist"
    at.run()
    assert any("No unique logged run" in w.value for w in at.warning)
