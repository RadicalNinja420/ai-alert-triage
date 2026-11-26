"""Proves that usernames, emails, internal hostnames and private IPs never reach the HTTP layer."""

from __future__ import annotations

import json
from urllib.parse import unquote

from tests.conftest import SAMPLES
from triage.ioc import extract_iocs
from triage.tools import build_tools, call_tool

FORBIDDEN = [
    # usernames / emails
    "deploy",
    "a.chen",
    "s.patel",
    "m.okafor",
    "p.nguyen",
    "j.rivera",
    "CORP",
    # internal hostnames / domains
    "web-prod-01",
    "FIN-WS-042",
    "HR-LT-117",
    "vulnscan-01",
    "OPS-WS-019",
    "SUP-WS-077",
    "MAIL-GW-01",
    "shop.example.com",
    "login.example.com",
    # private IPs
    "10.10.5.21",
    "10.10.8.42",
    "10.10.0.50",
    "10.10.20.14",
    "192.168.1.10",
    "127.0.0.1",
]


def _sent(recorder) -> str:
    """Everything that left the process: URLs (decoded), headers and bodies."""
    parts = []
    for r in recorder.requests:
        parts.append(unquote(str(r.url)))
        parts.extend(f"{k}:{v}" for k, v in r.headers.items())
        parts.append(r.content.decode(errors="ignore"))
    return "\n".join(parts).lower()


ATTEMPTS = FORBIDDEN + [
    "CORP\\a.chen",
    "j.rivera@example.com",
    "http://10.10.5.21/x",
    # what a prompt injection might try: smuggle data out inside a lookup
    "deploy.a-chen.attacker.test",
    "8.8.8.8",
]


def test_llm_cannot_push_sensitive_values_through_any_tool(make_live_service, settings):
    """Even if the model calls the network tools with sensitive values, nothing is sent."""
    service, recorder = make_live_service()
    for path in sorted(SAMPLES.glob("0*.json")):
        alert = json.loads(path.read_text(encoding="utf-8"))
        tools = build_tools(service, alert["alert_id"], extract_iocs(alert, settings))
        for value in ATTEMPTS:
            for name, arg in [
                ("check_ip_reputation", "ip"),
                ("check_domain_reputation", "domain"),
                ("check_file_hash", "sha256"),
            ]:
                result = call_tool(tools, name, {arg: value})
                assert result.kind == "error", (path.name, name, value)
    assert recorder.requests == []


def test_enriching_every_sample_only_sends_external_indicators(make_live_service, settings):
    service, recorder = make_live_service()
    allowed: set[str] = set()
    for path in sorted(SAMPLES.glob("0*.json")):
        alert = json.loads(path.read_text(encoding="utf-8"))
        for ioc in extract_iocs(alert, settings):
            service.enrich(ioc)
            if ioc.external:
                allowed.add(ioc.value.lower())

    assert recorder.requests, "expected some external lookups"
    sent = _sent(recorder)
    for value in FORBIDDEN:
        assert value.lower() not in sent, f"{value!r} reached the HTTP layer"

    # Each request carries exactly one indicator, and it is one we marked external.
    for r in recorder.requests:
        indicator = r.url.params.get("ipAddress") or r.url.path.rsplit("/", 1)[-1]
        assert any(indicator.lower() in a for a in allowed), indicator
        assert set(r.url.params.keys()) <= {"ipAddress", "maxAgeInDays"}
        assert r.content == b""  # GET only, no body (and no raw alert)
