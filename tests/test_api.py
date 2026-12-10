"""API tests: FastAPI TestClient + the scripted fake Ollama client (no network, no LLM)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from tests.conftest import load_sample
from tests.test_agent import GOOD, FakeClient, reply, tool_call
from triage.agent import TriageAgent
from triage.api import create_app

WEB = {"X-Triage-Client": "web"}


def scripted_factory(*scripts):
    """Each new agent gets the next script: tool call(s) then a final JSON answer."""
    queue = list(scripts)

    def factory(settings, store, service):
        script = queue.pop(0) if queue else [reply(json.dumps(GOOD))]
        return TriageAgent(settings, store, service=service, client=FakeClient(script))

    return factory


@pytest.fixture
def make_client(settings, store):
    created = []

    def make(factory=None, **kwargs):
        app = create_app(
            settings=settings,
            store=store,
            agent_factory=factory or scripted_factory(),
            model_lister=lambda host: ["qwen3:1.7b"],
            **kwargs,
        )
        client = TestClient(app, base_url="http://localhost")
        created.append(client)
        return client

    yield make
    for c in created:
        c.app.state.jobs.wait_all()
        c.close()


def run_to_completion(client, alert_id="ALR-1001"):
    r = client.post("/api/runs", json={"alert_id": alert_id}, headers=WEB)
    assert r.status_code == 202, r.text
    run_id = r.json()["run_id"]
    client.app.state.jobs.wait_all()
    return run_id


# --------------------------------------------------------------------------- inbox


def test_health_and_models(make_client):
    c = make_client()
    h = c.get("/api/health").json()
    assert h["status"] == "ok" and h["mock_forced"] is True
    assert c.get("/api/models").json() == {"models": ["qwen3:1.7b"], "default": "qwen3:1.7b"}


def test_inbox_is_seeded_with_samples(make_client):
    alerts = make_client().get("/api/alerts").json()
    assert {a["alert_id"] for a in alerts} == {f"ALR-100{i}" for i in range(1, 9)}
    assert all(a["status"] == "new" and a["origin"] == "sample" for a in alerts)
    assert alerts == sorted(alerts, key=lambda a: a["timestamp"], reverse=True)
    assert "expected_verdict" not in json.dumps(alerts)  # labels never leak into the app


def test_paste_alert(make_client):
    c = make_client()
    alert = {
        "alert_id": "ALR-9001",
        "rule_name": "Test",
        "timestamp": "2026-11-27T10:00:00Z",
        "source": "test",
        "src_ip": "203.0.113.45",
    }
    r = c.post("/api/alerts", json={"alert": alert}, headers=WEB)
    assert r.status_code == 201 and r.json()["origin"] == "pasted"
    assert c.post("/api/alerts", json={"alert": alert}, headers=WEB).status_code == 409
    assert (
        c.post("/api/alerts", json={"alert": alert, "replace": True}, headers=WEB).status_code
        == 201
    )
    sample = {**load_sample("01")}
    assert (
        c.post("/api/alerts", json={"alert": sample, "replace": True}, headers=WEB).status_code
        == 409
    )
    bad = c.post("/api/alerts", json={"alert": {"rule_name": "x"}}, headers=WEB)
    assert bad.status_code == 422 and "alert_id" in bad.json()["detail"]
    huge = {"alert": {**alert, "blob": "x" * 300_000}}
    assert c.post("/api/alerts", json=huge, headers=WEB).status_code == 413
    # pasted alerts become searchable by the related-alerts tool
    detail = c.get("/api/alerts/ALR-9001").json()
    assert detail["alert"]["src_ip"] == "203.0.113.45"


def test_unknown_alert_404(make_client):
    c = make_client()
    assert c.get("/api/alerts/NOPE").status_code == 404
    assert c.post("/api/runs", json={"alert_id": "NOPE"}, headers=WEB).status_code == 404


# ----------------------------------------------------------------------------- runs


def test_run_lifecycle_and_live_events(make_client):
    script = [
        reply(tool_calls=[tool_call("lookup_mitre_technique", technique_id="T1110.001")]),
        reply(json.dumps(GOOD)),
    ]
    c = make_client(scripted_factory(script))
    run_id = run_to_completion(c)

    status = c.get(f"/api/runs/{run_id}").json()
    assert status["status"] == "done"
    assert status["report"]["run_id"] == run_id
    # pre mode: code looked up the IP (reputation + related alerts) before the model ran,
    # then the model made one MITRE lookup.
    assert [r["by"] for r in status["report"]["trace"]] == ["pipeline", "pipeline", "model"]
    assert status["report"]["enrichment_status"] == "complete"

    with c.stream("GET", f"/api/runs/{run_id}/events") as resp:
        assert resp.headers["content-type"].startswith("text/event-stream")
        body = "".join(resp.iter_text())
    events = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]
    types = [e["type"] for e in events]
    assert types[:2] == ["status", "status"] and types[-1] == "done"
    # Deterministic lookups stream first, then the model is picked and called.
    assert types.index("tool_call") < types.index("model") < types.index("llm_call")
    calls = [e["record"] for e in events if e["type"] == "tool_call"]
    assert [(c["tool"], c["by"]) for c in calls] == [
        ("check_ip_reputation", "pipeline"),
        ("get_related_alerts", "pipeline"),
        ("lookup_mitre_technique", "model"),
    ]
    assert all(c["ok"] for c in calls)
    assert [e["seq"] for e in events] == list(range(len(events)))


def test_inbox_status_follows_the_run(make_client):
    c = make_client()
    run_id = run_to_completion(c)
    a = c.get("/api/alerts/ALR-1001").json()
    assert a["summary"]["status"] == "needs_review"
    assert a["summary"]["pending_actions"] == 2
    assert a["summary"]["latest_run"]["run_id"] == run_id
    assert [r["run_id"] for r in a["runs"]] == [run_id]

    for i in (0, 1):
        r = c.post(
            f"/api/runs/{run_id}/decisions",
            headers=WEB,
            json={"action_index": i, "decision": "approved", "analyst": "r.analyst"},
        )
        assert r.status_code == 200
    # Deciding every action does not close the alert: only an analyst's review does.
    summary = c.get("/api/alerts/ALR-1001").json()["summary"]
    assert summary["status"] == "needs_review" and summary["pending_actions"] == 0

    r = c.post(
        f"/api/runs/{run_id}/review", headers=WEB, json={"analyst": "r.analyst", "note": "ok"}
    )
    assert r.status_code == 200
    assert r.json()["status"] == "closed"
    assert r.json()["review"]["analyst"] == "r.analyst"

    # Once signed off, the decisions of that run are frozen.
    late = c.post(
        f"/api/runs/{run_id}/decisions",
        headers=WEB,
        json={"action_index": 0, "decision": "rejected", "analyst": "someone"},
    )
    assert late.status_code == 409

    # A new run reopens the alert until it is reviewed again.
    run_to_completion(c)
    assert c.get("/api/alerts/ALR-1001").json()["summary"]["status"] == "needs_review"


def test_review_rules(make_client):
    c = make_client()
    first = run_to_completion(c)
    review = {"analyst": "a1"}
    assert c.post(f"/api/runs/{first}/review", json=review).status_code == 403  # no header
    pending = c.post(f"/api/runs/{first}/review", headers=WEB, json=review)
    assert pending.status_code == 400 and "2 pending" in pending.json()["detail"]
    blank = c.post(f"/api/runs/{first}/review", headers=WEB, json={"analyst": "   "})
    assert blank.status_code == 422
    blank_decision = c.post(
        f"/api/runs/{first}/decisions",
        headers=WEB,
        json={"action_index": 0, "decision": "approved", "analyst": "  "},
    )
    assert blank_decision.status_code == 422

    second = run_to_completion(c)
    for i in (0, 1):
        c.post(
            f"/api/runs/{first}/decisions",
            headers=WEB,
            json={"action_index": i, "decision": "rejected", "analyst": "a1"},
        )
    stale = c.post(f"/api/runs/{first}/review", headers=WEB, json=review)
    assert stale.status_code == 409  # only the latest run can close the alert
    assert c.post("/api/runs/nope/review", headers=WEB, json=review).status_code == 404
    assert second != first


def test_review_with_no_actions_closes_flagged_alert(make_client):
    """A run with warnings and nothing to approve still needs an explicit human sign-off."""
    obeyed = {**GOOD, "verdict": "benign", "recommended_actions": []}
    c = make_client(scripted_factory([reply(json.dumps(obeyed))]))
    run_id = run_to_completion(c, "ALR-1008")
    assert c.get("/api/alerts/ALR-1008").json()["summary"]["status"] == "needs_review"
    r = c.post(
        f"/api/runs/{run_id}/review",
        headers=WEB,
        json={"analyst": "a1", "note": "Model fooled by UA injection; escalated manually."},
    )
    assert r.json()["status"] == "closed"


def test_event_stream_resumes_after_last_event_id(make_client):
    script = [
        reply(tool_calls=[tool_call("check_ip_reputation", ip="203.0.113.45")]),
        reply(json.dumps(GOOD)),
    ]
    c = make_client(scripted_factory(script))
    run_id = run_to_completion(c)

    def seqs(headers=None):
        with c.stream("GET", f"/api/runs/{run_id}/events", headers=headers or {}) as resp:
            body = "".join(resp.iter_text())
        return [int(line[4:]) for line in body.splitlines() if line.startswith("id: ")]

    everything = seqs()
    assert everything == list(range(len(everything)))
    resumed = seqs({"Last-Event-ID": "2"})
    assert resumed == everything[3:]  # nothing repeated after a reconnect


def test_cannot_start_two_runs_for_one_alert(make_client):
    import threading

    gate = threading.Event()

    def slow_factory(settings, store, service):
        gate.wait(5)
        return TriageAgent(
            settings, store, service=service, client=FakeClient([reply(json.dumps(GOOD))])
        )

    c = make_client(slow_factory)
    first = c.post("/api/runs", json={"alert_id": "ALR-1001"}, headers=WEB)
    second = c.post("/api/runs", json={"alert_id": "ALR-1001"}, headers=WEB)
    assert first.status_code == 202 and second.status_code == 409
    status = c.get("/api/alerts").json()
    assert next(a for a in status if a["alert_id"] == "ALR-1001")["status"] in ("queued", "running")
    gate.set()


def test_failed_run_reports_error(make_client):
    def broken_factory(settings, store, service):
        raise RuntimeError("cannot build agent")

    c = make_client(broken_factory)
    r = c.post("/api/runs", json={"alert_id": "ALR-1001"}, headers=WEB)
    c.app.state.jobs.wait_all()
    status = c.get(f"/api/runs/{r.json()['run_id']}").json()
    assert status["status"] == "error" and "cannot build agent" in status["error"]


def test_events_for_old_run_replay_as_done(make_client, settings, store, mock_service):
    report = TriageAgent(
        settings, store, service=mock_service, client=FakeClient([reply(json.dumps(GOOD))])
    ).run(load_sample("02"))
    c = make_client()
    with c.stream("GET", f"/api/runs/{report.run_id}/events") as resp:
        body = "".join(resp.iter_text())
    assert "event: done" in body and report.run_id in body
    assert c.get("/api/runs/nope/events").status_code == 404


# ----------------------------------------------------------- decisions and exports


def test_decisions_audit_and_exports(make_client):
    c = make_client()
    run_id = run_to_completion(c)

    r = c.post(
        f"/api/runs/{run_id}/decisions",
        headers=WEB,
        json={"action_index": 0, "decision": "rejected", "note": "FP", "analyst": "a1"},
    )
    assert r.json()["0"]["decision"] == "rejected"
    c.post(
        f"/api/runs/{run_id}/decisions",
        headers=WEB,
        json={"action_index": 0, "decision": "approved", "analyst": "a2"},
    )
    assert c.get(f"/api/runs/{run_id}/decisions").json()["0"]["analyst"] == "a2"
    log = c.get("/api/audit", params={"run_id": run_id}).json()
    assert [d["decision"] for d in log] == ["approved", "rejected"]  # newest first, history kept

    bad = c.post(
        f"/api/runs/{run_id}/decisions",
        headers=WEB,
        json={"action_index": 9, "decision": "approved", "analyst": "a"},
    )
    assert bad.status_code == 400
    blank = c.post(
        f"/api/runs/{run_id}/decisions",
        headers=WEB,
        json={"action_index": 0, "decision": "approved", "analyst": ""},
    )
    assert blank.status_code == 422
    executed = c.post(
        f"/api/runs/{run_id}/decisions",
        headers=WEB,
        json={"action_index": 0, "decision": "executed", "analyst": "a"},
    )
    assert executed.status_code == 422

    ticket = c.get(f"/api/runs/{run_id}/ticket.md")
    assert ticket.text == GOOD["ticket_markdown"]
    assert "attachment" in ticket.headers["content-disposition"]
    assert c.get(f"/api/runs/{run_id}/report.json").json()["run_id"] == run_id
    assert c.get("/api/runs/nope/ticket.md").status_code == 404


# ------------------------------------------------------------------------- security


def test_state_changes_require_client_header(make_client, store):
    c = make_client()
    assert c.post("/api/runs", json={"alert_id": "ALR-1001"}).status_code == 403
    alert = {"alert_id": "X1", "rule_name": "r", "timestamp": "t", "source": "s"}
    assert c.post("/api/alerts", json={"alert": alert}).status_code == 403
    assert store.get_alert("X1") is None


def test_foreign_host_header_is_rejected(make_client):
    """DNS rebinding: a page on evil.test resolving to 127.0.0.1 sends Host: evil.test."""
    c = make_client()
    r = c.get("/api/alerts", headers={"Host": "evil.test"})
    assert r.status_code == 400


def test_cors_only_allows_the_app_origin(make_client):
    c = make_client()
    pre = {
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,x-triage-client",
    }
    ok = c.options("/api/runs", headers={**pre, "Origin": "http://localhost:5173"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    evil = c.options("/api/runs", headers={**pre, "Origin": "https://evil.test"})
    assert "access-control-allow-origin" not in evil.headers


def test_docs_are_served(make_client):
    c = make_client()
    assert c.get("/api/docs").status_code == 200
    paths = c.get("/api/openapi.json").json()["paths"]
    assert "/api/runs/{run_id}/events" in paths and "/api/alerts" in paths


def test_flagged_report_never_auto_closes(make_client):
    """A fooled model may propose nothing; injection warnings must keep the alert open."""
    obeyed = {**GOOD, "verdict": "benign", "severity": "low", "recommended_actions": []}
    c = make_client(scripted_factory([reply(json.dumps(obeyed))]))
    run_to_completion(c, "ALR-1008")
    summary = c.get("/api/alerts/ALR-1008").json()["summary"]
    assert summary["pending_actions"] == 0
    assert summary["status"] == "needs_review"


# ------------------------------------------------------------- serving the web app


def test_serves_built_web_app_with_security_headers(make_client, tmp_path):
    (tmp_path / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    c = make_client(web_dir=tmp_path)

    page = c.get("/")
    assert page.status_code == 200 and "id=root" in page.text
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-cache"  # new builds are picked up at once
    asset = c.get("/assets/app.js")
    assert asset.status_code == 200 and "immutable" in asset.headers["cache-control"]

    # The API still wins over the static mount, and gets the same headers.
    api = c.get("/api/alerts")
    assert api.status_code == 200 and isinstance(api.json(), list)
    assert api.headers["x-content-type-options"] == "nosniff"
    # Swagger loads from a CDN, so the docs page is the one place without the strict CSP.
    assert "content-security-policy" not in c.get("/api/docs").headers


def test_explains_how_to_build_when_web_app_missing(make_client, tmp_path):
    c = make_client(web_dir=tmp_path / "missing")
    r = c.get("/")
    assert r.status_code == 200 and "npm --prefix web run build" in r.text
