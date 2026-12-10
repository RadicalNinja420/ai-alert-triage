"""Configuration loaded from environment variables / a local `.env` file.

API keys are only ever read from the environment. Mock mode is on when it is
forced (``--mock`` / ``TRIAGE_MOCK=true``) or when either enrichment key is missing,
so the demo always runs without credentials.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DATA = Path(__file__).resolve().parent / "data"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: str) -> tuple[str, ...]:
    raw = os.getenv(name, default)
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def _mode(value: str) -> Literal["pre", "agent"]:
    value = value.strip().lower()
    if value not in ("pre", "agent"):
        raise ValueError(f"TRIAGE_ENRICHMENT_MODE must be 'pre' or 'agent', not {value!r}.")
    return value  # type: ignore[return-value]


def _env_str(name: str) -> str | None:
    value = os.getenv(name, "").strip()
    return value or None


@dataclass(frozen=True)
class Settings:
    """Runtime settings. Immutable; use :meth:`with_mock` to derive a variant."""

    ollama_host: str
    model: str
    fallback_model: str
    think: bool
    num_ctx: int
    seed: int
    enrichment_mode: Literal["pre", "agent"]
    abuseipdb_api_key: str | None
    virustotal_api_key: str | None
    force_mock: bool
    db_path: Path
    audit_path: Path
    samples_dir: Path
    fixtures_dir: Path
    mitre_path: Path
    max_tool_calls: int
    agent_timeout_seconds: float
    cache_ttl_hours: int
    virustotal_requests_per_minute: int
    internal_domains: tuple[str, ...]
    internal_networks: tuple[str, ...]
    treat_documentation_ips_as_public: bool

    @property
    def mock_mode(self) -> bool:
        """True when enrichment uses canned fixtures instead of live APIs."""
        return self.force_mock or not (self.abuseipdb_api_key and self.virustotal_api_key)

    def with_mock(self, mock: bool = True) -> Settings:
        return replace(self, force_mock=mock)

    def with_mode(self, mode: Literal["pre", "agent"]) -> Settings:
        return replace(self, enrichment_mode=mode)

    def with_model(self, model: str) -> Settings:
        return replace(self, model=model)


def load_settings(env_file: Path | None = None) -> Settings:
    """Load settings from ``.env`` (if present) and the process environment."""
    load_dotenv(env_file or PROJECT_ROOT / ".env", override=False)

    def _path(name: str, default: Path) -> Path:
        raw = _env_str(name)
        path = Path(raw) if raw else default
        return path if path.is_absolute() else PROJECT_ROOT / path

    return Settings(
        ollama_host=os.getenv("OLLAMA_HOST", "http://localhost:11434"),
        model=os.getenv("TRIAGE_MODEL", "qwen3:1.7b"),
        fallback_model=os.getenv("TRIAGE_FALLBACK_MODEL", "llama3.2:1b"),
        think=_env_bool("TRIAGE_THINK", False),
        num_ctx=int(os.getenv("TRIAGE_NUM_CTX", "8192")),
        seed=int(os.getenv("TRIAGE_SEED", "42")),
        enrichment_mode=_mode(os.getenv("TRIAGE_ENRICHMENT_MODE", "pre")),
        abuseipdb_api_key=_env_str("ABUSEIPDB_API_KEY"),
        virustotal_api_key=_env_str("VIRUSTOTAL_API_KEY"),
        force_mock=_env_bool("TRIAGE_MOCK", False),
        db_path=_path("TRIAGE_DB_PATH", PROJECT_ROOT / "data" / "triage.db"),
        audit_path=_path("TRIAGE_AUDIT_PATH", PROJECT_ROOT / "data" / "audit.jsonl"),
        samples_dir=_path("TRIAGE_SAMPLES_DIR", PROJECT_ROOT / "samples"),
        fixtures_dir=_path("TRIAGE_FIXTURES_DIR", PROJECT_ROOT / "fixtures"),
        mitre_path=PACKAGE_DATA / "mitre_techniques.json",
        max_tool_calls=int(os.getenv("TRIAGE_MAX_TOOL_CALLS", "8")),
        agent_timeout_seconds=float(os.getenv("TRIAGE_TIMEOUT_SECONDS", "120")),
        cache_ttl_hours=int(os.getenv("TRIAGE_CACHE_TTL_HOURS", "24")),
        virustotal_requests_per_minute=int(os.getenv("VIRUSTOTAL_REQUESTS_PER_MINUTE", "4")),
        internal_domains=_env_list("TRIAGE_INTERNAL_DOMAINS", "example.com,corp.local"),
        internal_networks=_env_list(
            "TRIAGE_INTERNAL_NETWORKS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
        ),
        treat_documentation_ips_as_public=_env_bool("TRIAGE_DOC_IPS_ARE_PUBLIC", True),
    )
