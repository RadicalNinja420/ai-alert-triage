from __future__ import annotations

import httpx
from ollama._utils import convert_function_to_tool

from tests.conftest import load_sample
from triage.enrichment import DAILY_LIMITS
from triage.ioc import extract_iocs
from triage.ratelimit import RateLimiter
from triage.schemas import (
    DomainReputation,
    FileReputation,
    IPReputation,
    MitreTechnique,
    RelatedAlerts,
    ToolError,
)
from triage.tools import build_tools, call_tool

BAD_HASH = "b23dd95c4540fee68ffdd105694dbc4015dbc0df8d54d6c766e79036402d7d7e"
UNKNOWN_HASH = "0" * 64


# ---------------------------------------------------------------- mock mode (fixtures)


def test_ip_reputation_from_fixture(mock_service):
    r = mock_service.check_ip("203.0.113.45")
    assert isinstance(r, IPReputation)
    assert r.abuse_confidence_score == 100
    assert r.total_reports == 2381
    assert r.source == "mock:abuseipdb"
    assert r.cached is False


def test_unknown_ip_in_mock_mode_scores_zero(mock_service):
    r = mock_service.check_ip("203.0.113.200")
    assert isinstance(r, IPReputation) and r.abuse_confidence_score == 0


def test_private_ip_is_skipped(mock_service):
    r = mock_service.check_ip("10.10.5.21")
    assert isinstance(r, ToolError) and r.error_type == "skipped_internal"


def test_domain_reputation_from_fixture(mock_service):
    r = mock_service.check_domain("cdn-update.example.net")
    assert isinstance(r, DomainReputation)
    assert (r.malicious, r.suspicious, r.reputation) == (14, 3, -62)
    assert "malware" in r.categories


def test_domain_accepts_url_and_refuses_internal(mock_service):
    r = mock_service.check_domain("https://login.examp1e-sso.test/adfs/ls/")
    assert isinstance(r, DomainReputation) and r.domain == "login.examp1e-sso.test"
    internal = mock_service.check_domain("shop.example.com")
    assert isinstance(internal, ToolError) and internal.error_type == "skipped_internal"


def test_file_hash_from_fixture_and_not_found(mock_service):
    r = mock_service.check_hash(BAD_HASH.upper())
    assert isinstance(r, FileReputation)
    assert r.malicious == 52 and r.threat_label.startswith("trojan")
    missing = mock_service.check_hash(UNKNOWN_HASH)
    assert isinstance(missing, ToolError) and missing.error_type == "not_found"


def test_invalid_inputs_return_typed_errors(mock_service):
    assert mock_service.check_ip("deploy").error_type == "invalid_input"
    assert mock_service.check_domain("203.0.113.45").error_type == "invalid_input"
    assert mock_service.check_domain("not a domain").error_type == "invalid_input"
    assert mock_service.check_hash("abc123").error_type == "invalid_input"


def test_results_are_cached(mock_service):
    first = mock_service.check_ip("203.0.113.45")
    second = mock_service.check_ip("203.0.113.45")
    assert first.cached is False and second.cached is True
    assert second.abuse_confidence_score == first.abuse_confidence_score
    # "not found" is a real answer and is cached too
    mock_service.check_hash(UNKNOWN_HASH)
    assert mock_service.check_hash(UNKNOWN_HASH).cached is True


def test_cache_expires_after_ttl(store):
    store.cache_set("k", "{}", now=1000.0)
    assert store.cache_get("k", max_age_seconds=60, now=1059.0) == "{}"
    assert store.cache_get("k", max_age_seconds=60, now=1061.0) is None


def test_mitre_lookup(mock_service):
    r = mock_service.lookup_mitre("t1059.001")
    assert isinstance(r, MitreTechnique)
    assert r.name.endswith("PowerShell")
    assert r.url == "https://attack.mitre.org/techniques/T1059/001/"
    assert mock_service.lookup_mitre("T1110 Brute Force").technique_id == "T1110"
    missing = mock_service.lookup_mitre("T1059.009")
    assert missing.error_type == "not_found" and "T1059" in missing.message
    assert mock_service.lookup_mitre("brute force").error_type == "invalid_input"


def test_related_alerts_finds_other_alerts_only(mock_service):
    r = mock_service.related_alerts("203.0.113.45", exclude_alert_id="ALR-1008")
    assert isinstance(r, RelatedAlerts)
    assert [m.alert_id for m in r.matches] == ["ALR-1001"]
    # no partial matches: .4 must not match .45, example.com must not match shop.example.com
    assert mock_service.related_alerts("203.0.113.4").matches == []
    assert [m.alert_id for m in mock_service.related_alerts("login.example.com").matches] == [
        "ALR-1006"
    ]
    assert mock_service.related_alerts("example.com").matches == []  # only as a suffix
    # the alert being triaged is excluded from its own results
    own = mock_service.related_alerts("shop.example.com", exclude_alert_id="ALR-1008")
    assert own.matches == []


# ------------------------------------------------------------- live mode (MockTransport)


def test_live_requests_use_correct_endpoints_and_headers(make_live_service):
    service, rec = make_live_service()
    assert isinstance(service.check_ip("203.0.113.45"), IPReputation)
    assert isinstance(service.check_domain("cdn-update.example.net"), DomainReputation)
    assert isinstance(service.check_hash(BAD_HASH), FileReputation)

    abuse, vt_domain, vt_file = rec.requests
    assert abuse.url.path == "/api/v2/check"
    assert abuse.url.params["maxAgeInDays"] == "90"
    assert abuse.headers["Key"] == "test-abuse-key"
    assert abuse.headers["Accept"] == "application/json"
    assert vt_domain.url.path == "/api/v3/domains/cdn-update.example.net"
    assert vt_file.url.path == f"/api/v3/files/{BAD_HASH}"
    assert vt_domain.headers["x-apikey"] == "test-vt-key"


def test_live_cache_avoids_second_request(make_live_service):
    service, rec = make_live_service()
    service.check_ip("203.0.113.45")
    assert service.check_ip("203.0.113.45").cached is True
    assert len(rec.requests) == 1


def test_http_429_becomes_rate_limited_error_and_is_not_cached(make_live_service):
    service, rec = make_live_service(lambda r: httpx.Response(429, headers={"Retry-After": "30"}))
    r = service.check_ip("203.0.113.45")
    assert isinstance(r, ToolError)
    assert r.error_type == "rate_limited" and r.retry_after_seconds == 30
    service.check_ip("203.0.113.45")
    assert len(rec.requests) == 2  # transient errors are retried, not cached


def test_http_errors_are_typed(make_live_service):
    service, _ = make_live_service(lambda r: httpx.Response(401))
    r = service.check_domain("cdn-update.example.net")
    assert r.error_type == "http_error" and "test-vt-key" not in r.message

    service, _ = make_live_service(lambda r: httpx.Response(404))
    assert service.check_hash(UNKNOWN_HASH).error_type == "not_found"

    service, _ = make_live_service(lambda r: httpx.Response(200, json={"unexpected": True}))
    assert service.check_ip("203.0.113.45").error_type == "unknown"


def test_timeout_becomes_typed_error(make_live_service):
    def boom(request):
        raise httpx.ReadTimeout("slow", request=request)

    service, _ = make_live_service(boom)
    assert service.check_ip("203.0.113.45").error_type == "timeout"


def test_virustotal_rate_limiter_blocks_fifth_call_in_a_minute(make_live_service):
    clock = [0.0]
    limiter = RateLimiter(4, 60, clock=lambda: clock[0], sleep=lambda s: None)
    service, rec = make_live_service(limiter=limiter)
    domains = ["a.example.net", "b.example.net", "c.example.net", "d.example.net"]
    for d in domains:
        service.check_domain(d)
    blocked = service.check_domain("e.example.net")
    # VT_MAX_WAIT is 15s but the next slot frees in 60s, so it reports instead of waiting
    assert blocked.error_type == "rate_limited" and blocked.retry_after_seconds == 60
    assert len(rec.requests) == 4
    clock[0] = 61.0
    service.check_domain("e.example.net")
    assert len(rec.requests) == 5


def test_rate_limiter_waits_when_slot_is_close():
    clock, slept = [0.0], []

    def sleep(s):
        slept.append(s)
        clock[0] += s

    limiter = RateLimiter(1, 10, clock=lambda: clock[0], sleep=sleep)
    assert limiter.try_acquire() is None
    clock[0] = 5.0
    assert limiter.try_acquire(max_wait=6) is None
    assert slept == [5.0]


def test_daily_quota_stops_requests(make_live_service, store):
    service, rec = make_live_service()
    store.usage_increment("abuseipdb")
    store._conn.execute("UPDATE api_usage SET count = ?", (DAILY_LIMITS["abuseipdb"],))
    assert service.check_ip("203.0.113.45").error_type == "rate_limited"
    assert rec.requests == []


# --------------------------------------------------------------- LLM-facing functions


def test_ollama_can_build_schemas_from_tools(mock_service):
    for fn in build_tools(mock_service, None, []):
        tool = convert_function_to_tool(fn)
        params = tool.function.parameters
        assert tool.function.name == fn.__name__
        assert tool.function.description
        assert len(params.required) == 1
        (name,) = params.required
        assert params.properties[name].type == "string"
        assert params.properties[name].description


def test_call_tool_never_raises(mock_service, settings):
    iocs = extract_iocs(load_sample("08"), settings)
    tools = build_tools(mock_service, "ALR-1008", iocs)
    ok = call_tool(tools, "get_related_alerts", {"indicator": "203.0.113.45"})
    assert [m.alert_id for m in ok.matches] == ["ALR-1001"]
    rep = call_tool(tools, "check_ip_reputation", {"ip": "203.0.113.45"})
    assert rep.kind == "ip_reputation"
    # A public IP that is not in this alert is refused, even though it is valid.
    other = call_tool(tools, "check_ip_reputation", {"ip": "203.0.113.77"})
    assert other.error_type == "not_in_alert"
    assert call_tool(tools, "delete_everything", {"x": "y"}).error_type == "invalid_input"
    assert call_tool(tools, "check_ip_reputation", {"address": "1.2.3.4"}).error_type == (
        "invalid_input"
    )
    assert call_tool(tools, "check_ip_reputation", {}).error_type == "invalid_input"


def test_related_alerts_strips_type_labels(mock_service):
    for value in ("ip: 203.0.113.45", "IP=203.0.113.45", "indicator: 203.0.113.45"):
        r = mock_service.related_alerts(value, exclude_alert_id="ALR-1008")
        assert [m.alert_id for m in r.matches] == ["ALR-1001"], value
    # a URL's scheme is not a type label
    url = mock_service.related_alerts("http://203.0.113.45/x.sh")
    assert [m.alert_id for m in url.matches] == ["ALR-1001"]
