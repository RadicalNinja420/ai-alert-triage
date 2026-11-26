from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from triage.config import PROJECT_ROOT, Settings, load_settings
from triage.enrichment import EnrichmentService
from triage.ratelimit import RateLimiter
from triage.store import Store

SAMPLES = PROJECT_ROOT / "samples"
FIXTURES = PROJECT_ROOT / "fixtures"


def load_sample(prefix: str) -> dict:
    path = next(SAMPLES.glob(f"{prefix}*.json"))
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Deterministic mock-mode settings with an isolated database."""
    return replace(
        load_settings(),
        abuseipdb_api_key=None,
        virustotal_api_key=None,
        force_mock=True,
        db_path=tmp_path / "test.db",
        samples_dir=SAMPLES,
        fixtures_dir=FIXTURES,
        internal_domains=("example.com", "corp.local"),
        internal_networks=("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
        treat_documentation_ips_as_public=True,
        cache_ttl_hours=24,
    )


@pytest.fixture
def live_settings(settings: Settings) -> Settings:
    """Live-mode settings with fake keys; pair with a MockTransport, never the internet."""
    return replace(
        settings,
        abuseipdb_api_key="test-abuse-key",
        virustotal_api_key="test-vt-key",
        force_mock=False,
    )


@pytest.fixture
def store(settings: Settings) -> Store:
    s = Store(settings.db_path)
    yield s
    s.close()


@pytest.fixture
def mock_service(settings: Settings, store: Store) -> EnrichmentService:
    return EnrichmentService(settings, store)


class Recorder:
    """httpx MockTransport that records every request and replies via a handler."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.requests: list[httpx.Request] = []
        self._handler = handler

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._handler(request)


def fixture_handler(request: httpx.Request) -> httpx.Response:
    """Serve the repo fixtures as if they were the real APIs."""
    if request.url.host == "api.abuseipdb.com":
        ip = request.url.params["ipAddress"]
        data = json.loads((FIXTURES / "abuseipdb.json").read_text())
        body = data.get(ip, {"data": {"ipAddress": ip, "abuseConfidenceScore": 0}})
        return httpx.Response(200, json=body)
    if request.url.host == "www.virustotal.com":
        _, _, _, collection, value = request.url.path.split("/", 4)
        data = json.loads((FIXTURES / f"virustotal_{collection}.json").read_text())
        if value in data:
            return httpx.Response(200, json=data[value])
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
    return httpx.Response(500)


@pytest.fixture
def make_live_service(live_settings: Settings, store: Store):
    def _make(
        handler: Callable[[httpx.Request], httpx.Response] = fixture_handler,
        limiter: RateLimiter | None = None,
    ) -> tuple[EnrichmentService, Recorder]:
        recorder = Recorder(handler)
        client = httpx.Client(transport=httpx.MockTransport(recorder))
        service = EnrichmentService(
            live_settings, store, http=client, vt_limiter=limiter or RateLimiter(1000, 60)
        )
        return service, recorder

    return _make
