"""Read-only enrichment: AbuseIPDB, VirusTotal, offline MITRE ATT&CK and the local alert store.

Every public method returns a typed result or a :class:`ToolError`. None of them raise,
so a failed lookup never breaks the agent loop. Before any HTTP request, the input is
checked again: private IPs, internal domains, usernames and other free text are refused
here and never reach the HTTP client.

Mock mode reads ``fixtures/`` (stored in the real API response shapes) and runs through
the same parsers as live mode.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from pydantic import TypeAdapter

from triage.config import Settings
from triage.ioc import is_internal_domain, is_public_ip, normalise_domain, parse_ip, url_host
from triage.ratelimit import RateLimiter
from triage.schemas import (
    IOC,
    Alert,
    DomainReputation,
    FileReputation,
    IPReputation,
    MitreTechnique,
    RelatedAlert,
    RelatedAlerts,
    ToolError,
    ToolErrorType,
    ToolResult,
)
from triage.store import Store

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3"
DAILY_LIMITS = {"abuseipdb": 1000, "virustotal": 500}
VT_MAX_WAIT_SECONDS = 15.0  # wait this long for a VT slot before reporting rate_limited
HTTP_TIMEOUT_SECONDS = 10.0

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)
_TYPE_LABEL_RE = re.compile(
    r"^(?:ip|domain|url|hash|sha256|md5|sha1|user(?:name)?|host(?:name)?|indicator)\s*[:=]\s*",
    re.IGNORECASE,
)

_result_adapter: TypeAdapter[ToolResult] = TypeAdapter(ToolResult)


def allowed_indicators(iocs: list[IOC]) -> frozenset[str]:
    """External IOC values (plus URL hosts) that the network tools may look up for one alert."""
    allowed: set[str] = set()
    for ioc in iocs:
        if not ioc.external:
            continue
        allowed.add(ioc.value.lower())
        if ioc.type == "url" and (host := url_host(ioc.value)):
            allowed.add(host)
    return frozenset(allowed)


def _clip(value: Any, limit: int = 120) -> str | None:
    """Third-party strings are untrusted too: keep them short."""
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class EnrichmentService:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        http: httpx.Client | None = None,
        vt_limiter: RateLimiter | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.mock = settings.mock_mode
        self._http = http or httpx.Client(timeout=HTTP_TIMEOUT_SECONDS)
        self._vt_limiter = vt_limiter or RateLimiter(settings.virustotal_requests_per_minute, 60)
        self._fixtures: dict[str, dict[str, Any]] = {}
        self._mitre: dict[str, dict[str, Any]] | None = None

    # ================================================================== public tools
    #
    # ``allowed``: during an agent run, the set of indicators extracted from the alert and
    # marked external (see :func:`allowed_indicators`). Anything else the model asks for,
    # such as a username that looks like a domain or a domain built to smuggle data out,
    # is refused before any network call.

    def check_ip(self, ip: str, allowed: frozenset[str] | None = None) -> IPReputation | ToolError:
        tool, value = "check_ip_reputation", str(ip).strip()
        if parse_ip(value) is None:
            return self._error(tool, value, "invalid_input", "Not a valid IP address.", "local")
        if not is_public_ip(value, self.settings):
            return self._error(
                tool,
                value,
                "skipped_internal",
                "Private, reserved or internal IP: not sent to external services.",
                "local",
            )
        if refused := self._refuse_unlisted(tool, value, allowed):
            return refused
        return self._cached(f"abuseipdb:ip:{value}", lambda: self._fetch_ip(value))

    def check_domain(
        self, domain: str, allowed: frozenset[str] | None = None
    ) -> DomainReputation | ToolError:
        tool, value = "check_domain_reputation", str(domain).strip()
        if "://" in value:
            value = url_host(value) or ""
        value = normalise_domain(value)
        if parse_ip(value) is not None:
            return self._error(
                tool, value, "invalid_input", "This is an IP; use check_ip_reputation.", "local"
            )
        if not DOMAIN_RE.match(value):
            return self._error(tool, value, "invalid_input", "Not a valid domain name.", "local")
        if is_internal_domain(value, self.settings):
            return self._error(
                tool,
                value,
                "skipped_internal",
                "Internal domain: not sent to external services.",
                "local",
            )
        if refused := self._refuse_unlisted(tool, value, allowed):
            return refused
        return self._cached(f"virustotal:domain:{value}", lambda: self._fetch_domain(value))

    def check_hash(
        self, file_hash: str, allowed: frozenset[str] | None = None
    ) -> FileReputation | ToolError:
        tool, value = "check_file_hash", str(file_hash).strip().lower()
        if not HASH_RE.match(value):
            return self._error(
                tool, value, "invalid_input", "Not an MD5, SHA-1 or SHA-256 hash.", "local"
            )
        if refused := self._refuse_unlisted(tool, value, allowed):
            return refused
        return self._cached(f"virustotal:file:{value}", lambda: self._fetch_file(value))

    def lookup_mitre(self, technique_id: str) -> MitreTechnique | ToolError:
        tool, source = "lookup_mitre_technique", "local:mitre_attack"
        match = TECHNIQUE_RE.search(str(technique_id))
        if not match:
            return self._error(
                tool, str(technique_id), "invalid_input", "Expected an ID like T1110.", source
            )
        tid = match.group(0).upper()
        entry = self._mitre_db().get(tid)
        if entry is None:
            parent = tid.split(".")[0]
            hint = f" Parent technique {parent} is available." if parent in self._mitre_db() else ""
            return self._error(
                tool, tid, "not_found", f"Technique not in the bundled subset.{hint}", source
            )
        return MitreTechnique(
            source=source,
            technique_id=tid,
            name=entry["name"],
            tactics=entry.get("tactics", []),
            description=entry.get("description", ""),
            url=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
        )

    def mitre_name(self, technique_id: str) -> str | None:
        """Canonical technique name from the bundled subset, or None if not bundled."""
        entry = self._mitre_db().get(technique_id.strip().upper())
        return entry["name"] if entry else None

    def related_alerts(
        self, indicator: str, exclude_alert_id: str | None = None
    ) -> RelatedAlerts | ToolError:
        """Search the local alert store. Purely local, so any indicator type is allowed."""
        tool, source, value = "get_related_alerts", "local:alert_store", str(indicator).strip()
        value = _TYPE_LABEL_RE.sub("", value)  # small models sometimes send "ip: 1.2.3.4"
        if len(value) < 3:
            return self._error(tool, value, "invalid_input", "Indicator too short.", source)
        pattern = re.compile(rf"(?<![\w.@-]){re.escape(value)}(?![\w-])", re.IGNORECASE)
        matches: list[RelatedAlert] = []
        for alert in self._alert_store():
            if alert.alert_id == exclude_alert_id:
                continue
            if pattern.search(json.dumps(alert.raw(), ensure_ascii=False)):
                matches.append(
                    RelatedAlert(
                        alert_id=alert.alert_id,
                        rule_name=alert.rule_name,
                        timestamp=alert.timestamp,
                    )
                )
        return RelatedAlerts(source=source, indicator=value, matches=matches[:10])

    def _alert_store(self) -> list[Alert]:
        """Sample alert files plus alerts pasted into the web inbox (deduplicated by ID)."""
        alerts: dict[str, Alert] = {}
        for path in sorted(self.settings.samples_dir.glob("*.json")):
            if path.name == "labels.json":
                continue
            try:
                alert = Alert.model_validate_json(path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                continue
            alerts.setdefault(alert.alert_id, alert)
        for row in self.store.list_alerts():
            try:
                alerts.setdefault(row["alert_id"], Alert.model_validate(row["alert"]))
            except ValueError:
                continue
        return sorted(alerts.values(), key=lambda a: a.alert_id)

    def enrich(self, ioc: IOC) -> list[ToolResult]:
        """Deterministically enrich one extracted IOC (respects ``ioc.external``)."""
        if not ioc.external:
            return []
        if ioc.type == "ip":
            return [self.check_ip(ioc.value)]
        if ioc.type == "domain":
            return [self.check_domain(ioc.value)]
        if ioc.type == "url":
            host = url_host(ioc.value)
            if host and parse_ip(host):
                return [self.check_ip(host)]
            return [self.check_domain(ioc.value)]
        if ioc.type in {"sha256", "sha1", "md5"}:
            return [self.check_hash(ioc.value)]
        return []

    # ============================================================== fetch + parse

    def _fetch_ip(self, ip: str) -> IPReputation | ToolError:
        tool = "check_ip_reputation"
        if self.mock:
            raw = self._fixture("abuseipdb").get(ip) or {
                "data": {"ipAddress": ip, "abuseConfidenceScore": 0, "totalReports": 0}
            }
            return self._parse(tool, ip, "mock:abuseipdb", raw, self._parse_abuseipdb)
        resp = self._get(
            tool,
            ip,
            "abuseipdb",
            ABUSEIPDB_URL,
            headers={"Key": self.settings.abuseipdb_api_key or "", "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
        )
        if isinstance(resp, ToolError):
            return resp
        return self._parse(tool, ip, "abuseipdb", resp, self._parse_abuseipdb)

    def _fetch_domain(self, domain: str) -> DomainReputation | ToolError:
        return self._fetch_vt("check_domain_reputation", domain, "domains", self._parse_vt_domain)

    def _fetch_file(self, file_hash: str) -> FileReputation | ToolError:
        return self._fetch_vt("check_file_hash", file_hash, "files", self._parse_vt_file)

    def _fetch_vt(
        self, tool: str, value: str, collection: str, parser: Callable[[dict, str, str], Any]
    ) -> Any:
        if self.mock:
            raw = self._fixture(f"virustotal_{collection}").get(value)
            if raw is None:
                return self._error(
                    tool, value, "not_found", "No VirusTotal record.", "mock:virustotal"
                )
            return self._parse(tool, value, "mock:virustotal", raw, parser)
        wait = self._vt_limiter.try_acquire(max_wait=VT_MAX_WAIT_SECONDS)
        if wait is not None:
            return self._error(
                tool,
                value,
                "rate_limited",
                "VirusTotal per-minute limit reached (free tier: 4/min).",
                "virustotal",
                retry_after=math.ceil(wait),
            )
        resp = self._get(
            tool,
            value,
            "virustotal",
            f"{VIRUSTOTAL_URL}/{collection}/{value}",
            headers={"x-apikey": self.settings.virustotal_api_key or ""},
        )
        if isinstance(resp, ToolError):
            return resp
        return self._parse(tool, value, "virustotal", resp, parser)

    @staticmethod
    def _parse_abuseipdb(raw: dict, ip: str, source: str) -> IPReputation:
        d = raw["data"]
        return IPReputation(
            source=source,
            ip=d.get("ipAddress", ip),
            abuse_confidence_score=int(d.get("abuseConfidenceScore") or 0),
            country_code=_clip(d.get("countryCode"), 8),
            isp=_clip(d.get("isp")),
            usage_type=_clip(d.get("usageType")),
            total_reports=int(d.get("totalReports") or 0),
            last_reported_at=_clip(d.get("lastReportedAt"), 40),
            is_tor=bool(d.get("isTor", False)),
        )

    @staticmethod
    def _vt_stats(attrs: dict) -> dict[str, int]:
        stats = attrs.get("last_analysis_stats") or {}
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "reputation": int(attrs.get("reputation", 0)),
        }

    def _parse_vt_domain(self, raw: dict, domain: str, source: str) -> DomainReputation:
        attrs = raw["data"]["attributes"]
        categories = sorted(
            {c for v in (attrs.get("categories") or {}).values() if (c := _clip(v, 60))}
        )
        return DomainReputation(
            source=source, domain=domain, categories=categories[:10], **self._vt_stats(attrs)
        )

    def _parse_vt_file(self, raw: dict, file_hash: str, source: str) -> FileReputation:
        data = raw["data"]
        attrs = data["attributes"]
        threat = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
        return FileReputation(
            source=source,
            sha256=str(data.get("id", file_hash)).lower(),
            meaningful_name=_clip(attrs.get("meaningful_name")),
            type_description=_clip(attrs.get("type_description")),
            threat_label=_clip(threat),
            **self._vt_stats(attrs),
        )

    # ==================================================================== plumbing

    def _refuse_unlisted(
        self, tool: str, value: str, allowed: frozenset[str] | None
    ) -> ToolError | None:
        if allowed is None or value.lower() in allowed:
            return None
        return self._error(
            tool,
            value,
            "not_in_alert",
            "Only external indicators that appear in this alert can be looked up.",
            "local",
        )

    def _get(
        self,
        tool: str,
        indicator: str,
        provider: str,
        url: str,
        headers: dict[str, str],
        params: dict[str, str] | None = None,
    ) -> dict | ToolError:
        if self.store.usage_count(provider) >= DAILY_LIMITS[provider]:
            return self._error(
                tool, indicator, "rate_limited", f"Daily {provider} quota used up.", provider
            )
        try:
            resp = self._http.get(url, headers=headers, params=params)
        except httpx.TimeoutException:
            return self._error(tool, indicator, "timeout", f"{provider} timed out.", provider)
        except httpx.HTTPError as exc:
            return self._error(
                tool,
                indicator,
                "http_error",
                f"{provider} request failed: {type(exc).__name__}",
                provider,
            )
        self.store.usage_increment(provider)
        if resp.status_code == 429:
            retry = resp.headers.get("Retry-After", "")
            return self._error(
                tool,
                indicator,
                "rate_limited",
                f"{provider} returned HTTP 429 (rate limit).",
                provider,
                retry_after=int(retry) if retry.isdigit() else 60,
            )
        if resp.status_code == 404:
            return self._error(tool, indicator, "not_found", f"No {provider} record.", provider)
        if resp.status_code in (401, 403):
            return self._error(
                tool, indicator, "http_error", f"{provider} rejected the API key.", provider
            )
        if resp.status_code >= 400:
            return self._error(
                tool,
                indicator,
                "http_error",
                f"{provider} returned HTTP {resp.status_code}.",
                provider,
            )
        try:
            return resp.json()
        except ValueError:
            return self._error(
                tool, indicator, "unknown", f"{provider} sent invalid JSON.", provider
            )

    def _parse(
        self, tool: str, value: str, source: str, raw: dict, parser: Callable[[dict, str, str], Any]
    ) -> Any:
        try:
            return parser(raw, value, source)
        except (KeyError, TypeError, ValueError) as exc:
            return self._error(
                tool,
                value,
                "unknown",
                f"Unexpected response format ({type(exc).__name__}).",
                source,
            )

    def _cached(self, key: str, fetch: Callable[[], Any]) -> Any:
        key = f"mock:{key}" if self.mock else key
        hit = self.store.cache_get(key, self.settings.cache_ttl_hours * 3600)
        if hit is not None:
            return _result_adapter.validate_json(hit).model_copy(update={"cached": True})
        result = fetch()
        # Cache real answers ("not found" included) but never transient failures.
        if not isinstance(result, ToolError) or result.error_type == "not_found":
            self.store.cache_set(key, result.model_dump_json())
        return result

    @staticmethod
    def _error(
        tool: str,
        indicator: str,
        error_type: ToolErrorType,
        message: str,
        source: str,
        retry_after: int | None = None,
    ) -> ToolError:
        return ToolError(
            source=source,
            tool=tool,
            indicator=indicator,
            error_type=error_type,
            message=message,
            retry_after_seconds=retry_after,
        )

    def _fixture(self, name: str) -> dict[str, Any]:
        if name not in self._fixtures:
            path: Path = self.settings.fixtures_dir / f"{name}.json"
            try:
                self._fixtures[name] = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self._fixtures[name] = {}
        return self._fixtures[name]

    def _mitre_db(self) -> dict[str, dict[str, Any]]:
        if self._mitre is None:
            data = json.loads(self.settings.mitre_path.read_text(encoding="utf-8"))
            self._mitre = {t["id"].upper(): t for t in data["techniques"]}
        return self._mitre
