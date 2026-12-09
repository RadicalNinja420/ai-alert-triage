"""Discover which installed Ollama models can be used by the agent."""

from __future__ import annotations

import ollama


def list_tool_models(host: str, timeout: float = 5.0) -> list[str]:
    """Installed models that support tool calling. Empty if Ollama is unreachable."""
    try:
        client = ollama.Client(host=host, timeout=timeout)
        names = [m.model for m in client.list().models if m.model]
        return [n for n in names if "tools" in (client.show(n).capabilities or [])]
    except Exception:  # noqa: BLE001 - any failure just means "no models to offer"
        return []
