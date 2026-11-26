"""Indicator extraction and the "may this leave the machine?" filter.

``IOC.external`` is the single gate for data minimisation: only public IPs,
non-internal domains/URLs and file hashes are marked external. Usernames, emails,
hostnames, private IPs and internal domains are always ``external=False`` and the
enrichment service refuses them again before any HTTP call (defence in depth).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from triage.config import Settings
from triage.schemas import IOC, Alert, IOCType

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# RFC 5737 / RFC 3849 documentation ranges. Python reports them as non-global, but the
# samples use them as stand-ins for public internet addresses.
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
INTERNAL_SUFFIXES = (".local", ".localdomain", ".internal", ".lan", ".corp", ".home.arpa")

# Free-text domain matches must end in one of these TLDs. This keeps "a.chen",
# "WINWORD.EXE" or "stage2.ps1" from being treated as domains.
_TLDS = """
    com net org io co info biz xyz top online site app dev cloud ru cn de uk nl fr ca us
    eu au in br jp kr tk ml ga cf gq pw cc ws me tv test example local internal corp lan
"""
KNOWN_TLDS = frozenset(_TLDS.split())

USERNAME_KEYS = frozenset({"user", "username", "user_name", "account", "users_tried", "src_user"})
HOSTNAME_KEYS = frozenset(
    {"hostname", "src_hostname", "dest_hostname", "host_name", "computer", "device_name"}
)

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d|/\d)")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\[\]()]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
DOMAIN_RE = re.compile(
    r"(?<![\w@.\-/])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![\w-])",
    re.IGNORECASE,
)
HASH_RES: tuple[tuple[IOCType, re.Pattern[str]], ...] = (
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
)


# ----------------------------------------------------------------------------- filters


@lru_cache(maxsize=32)
def _parse_networks(
    networks: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    parsed = []
    for net in networks:
        try:
            parsed.append(ipaddress.ip_network(net, strict=False))
        except ValueError:
            continue
    return tuple(parsed)


def parse_ip(value: str) -> IPAddress | None:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def is_public_ip(value: str, settings: Settings) -> bool:
    """True only for addresses that may be sent to an external reputation service."""
    addr = parse_ip(value)
    if addr is None:
        return False
    if any(addr in net for net in _parse_networks(settings.internal_networks)):
        return False
    if settings.treat_documentation_ips_as_public and any(
        addr in net for net in DOCUMENTATION_NETWORKS
    ):
        return True
    # is_global alone is not enough: Python reports some multicast ranges as global.
    return addr.is_global and not addr.is_multicast


def normalise_domain(value: str) -> str:
    return value.strip().lower().rstrip(".")


def is_internal_domain(domain: str, settings: Settings) -> bool:
    d = normalise_domain(domain)
    if "." not in d or d.endswith(INTERNAL_SUFFIXES):
        return True
    return any(d == x or d.endswith("." + x) for x in settings.internal_domains)


def url_host(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return normalise_domain(host) if host else None


# --------------------------------------------------------------------------- extraction


def _walk(node: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Yield (parent_key, string_value) for every string leaf in a JSON structure."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, str(k).lower())
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item, key)
    elif isinstance(node, str):
        yield key, node


class _Collector:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.iocs: list[IOC] = []
        self._seen: set[str] = set()

    def add(self, ioc_type: IOCType, value: str) -> None:
        value = value.strip()
        key = value.lower()
        if not value or key in self._seen:
            return
        self._seen.add(key)
        self.iocs.append(IOC(type=ioc_type, value=value, external=self._external(ioc_type, value)))

    def _external(self, ioc_type: IOCType, value: str) -> bool:
        if ioc_type == "ip":
            return is_public_ip(value, self.settings)
        if ioc_type == "domain":
            return not is_internal_domain(value, self.settings)
        if ioc_type == "url":
            host = url_host(value)
            if host is None:
                return False
            if parse_ip(host):
                return is_public_ip(host, self.settings)
            return not is_internal_domain(host, self.settings)
        # Hashes may be looked up; usernames, emails and hostnames never leave the machine.
        return ioc_type in {"sha256", "sha1", "md5"}


def extract_iocs(alert: Alert | dict[str, Any], settings: Settings) -> list[IOC]:
    """Extract indicators from an alert. Enrichment fields are left empty."""
    data = alert.raw() if isinstance(alert, Alert) else alert
    c = _Collector(settings)
    leaves = list(_walk(data))

    # 1. Key-driven: usernames and hostnames (context tells us what they are).
    for key, value in leaves:
        if key in USERNAME_KEYS and not EMAIL_RE.fullmatch(value.strip()):
            c.add("username", value)
        elif key in HOSTNAME_KEYS and parse_ip(value) is None:
            c.add("hostname", value.strip().rstrip("."))

    # 2. Pattern-driven, most specific first so a URL's host is also a domain IOC.
    for _, value in leaves:
        for m in URL_RE.finditer(value):
            url = m.group(0).rstrip(".,;:")
            c.add("url", url)
            host = url_host(url)
            if host and parse_ip(host) is None:
                c.add("domain", host)
        for m in EMAIL_RE.finditer(value):
            c.add("email", m.group(0).lower())
            c.add("domain", normalise_domain(m.group(0).split("@", 1)[1]))
        for m in IPV4_RE.finditer(value):
            if parse_ip(m.group(0)):
                c.add("ip", m.group(0))
        for hash_type, pattern in HASH_RES:
            for m in pattern.finditer(value):
                c.add(hash_type, m.group(0).lower())
        for m in DOMAIN_RE.finditer(value):
            if m.group(2).lower() in KNOWN_TLDS:
                c.add("domain", normalise_domain(m.group(1)))

    order = ["ip", "domain", "url", "sha256", "sha1", "md5", "email", "hostname", "username"]
    return sorted(c.iocs, key=lambda i: order.index(i.type))
