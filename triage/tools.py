"""The functions the LLM can call.

The Ollama SDK builds each tool schema from the function's type hints and its
Google-style docstring, so the docstrings below are the LLM's documentation.
Every tool is read-only and returns a pydantic model; none of them raise.
"""

from __future__ import annotations

from collections.abc import Callable

from pydantic import BaseModel

from triage.enrichment import EnrichmentService, allowed_indicators
from triage.schemas import IOC, ToolError

Tool = Callable[..., BaseModel]


def build_tools(
    service: EnrichmentService, current_alert_id: str | None, iocs: list[IOC]
) -> list[Tool]:
    """Create the tool functions for one alert.

    The network tools only accept the external indicators extracted from this alert
    (``iocs``), so the model cannot send anything else out, even if it is tricked
    into trying.
    """
    allowed = allowed_indicators(iocs)

    def check_ip_reputation(ip: str) -> BaseModel:
        """Check the abuse reputation of a public IP address using AbuseIPDB.

        Private, reserved and internal IPs are refused and never sent out.

        Args:
            ip: One IPv4 or IPv6 address copied exactly from the alert.

        Returns:
            Abuse confidence score (0-100), country, ISP and report count, or an error.
        """
        return service.check_ip(ip, allowed=allowed)

    def check_domain_reputation(domain: str) -> BaseModel:
        """Check the reputation of an external domain using VirusTotal.

        Internal company domains are refused and never sent out.

        Args:
            domain: One domain name copied exactly from the alert (a URL is also accepted).

        Returns:
            Counts of malicious/suspicious/harmless verdicts and a reputation score, or an error.
        """
        return service.check_domain(domain, allowed=allowed)

    def check_file_hash(sha256: str) -> BaseModel:
        """Look up a file hash in VirusTotal to see whether it is known malware.

        Args:
            sha256: The file's SHA-256 hash (MD5 and SHA-1 are also accepted).

        Returns:
            Detection counts, file type and threat label, or a not_found error if unknown.
        """
        return service.check_hash(sha256, allowed=allowed)

    def lookup_mitre_technique(technique_id: str) -> BaseModel:
        """Get the name, tactics and description of a MITRE ATT&CK technique (offline).

        Args:
            technique_id: The ATT&CK ID you chose from the evidence, written as T + 4 digits,
                optionally followed by "." + 3 digits for a sub-technique.

        Returns:
            Technique name, tactics and a short description, or a not_found error.
        """
        return service.lookup_mitre(technique_id)

    def get_related_alerts(indicator: str) -> BaseModel:
        """Search the local alert history for other alerts that contain the same indicator.

        This search is local only; nothing is sent over the network.

        Args:
            indicator: An IP, domain, hash, username or hostname to search for.

        Returns:
            The IDs, rule names and timestamps of matching alerts (excluding this one).
        """
        return service.related_alerts(indicator, exclude_alert_id=current_alert_id)

    return [
        check_ip_reputation,
        check_domain_reputation,
        check_file_hash,
        lookup_mitre_technique,
        get_related_alerts,
    ]


def call_tool(tools: list[Tool], name: str, arguments: dict) -> BaseModel:
    """Run a tool by name with LLM-supplied arguments. Never raises."""
    registry = {t.__name__: t for t in tools}
    fn = registry.get(name)
    target = str(next(iter(arguments.values()), "")) if arguments else ""
    if fn is None:
        return ToolError(
            source="local",
            tool=name,
            indicator=target,
            error_type="invalid_input",
            message=f"Unknown tool. Available: {', '.join(registry)}.",
        )
    try:
        return fn(**arguments)
    except TypeError as exc:  # wrong/missing argument names from the model
        return ToolError(
            source="local",
            tool=name,
            indicator=target,
            error_type="invalid_input",
            message=f"Bad arguments: {exc}",
        )
    except Exception as exc:  # noqa: BLE001 - a tool must never kill the agent loop
        return ToolError(
            source="local",
            tool=name,
            indicator=target,
            error_type="unknown",
            message=f"Tool failed: {type(exc).__name__}",
        )
