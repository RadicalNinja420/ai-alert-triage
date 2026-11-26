from __future__ import annotations

from dataclasses import replace

import pytest

from tests.conftest import load_sample
from triage.ioc import extract_iocs, is_internal_domain, is_public_ip


def by_type(iocs, ioc_type):
    return {i.value for i in iocs if i.type == ioc_type}


# ------------------------------------------------------------------ private-IP filter


@pytest.mark.parametrize(
    "ip",
    [
        "10.10.5.21",
        "172.16.4.2",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.10.1",  # link-local
        "100.64.0.1",  # carrier-grade NAT
        "0.0.0.0",
        "224.0.0.1",  # multicast
        "255.255.255.255",
        "::1",
        "fe80::1",
        "fd00::1",
        "::ffff:10.0.0.1",  # IPv4-mapped private
        "not-an-ip",
        "",
    ],
)
def test_private_and_invalid_ips_are_not_public(ip, settings):
    assert is_public_ip(ip, settings) is False


def test_global_ips_are_public(settings):
    assert is_public_ip("8.8.8.8", settings)
    assert is_public_ip("2606:4700::1111", settings)


def test_documentation_ranges_follow_the_flag(settings):
    for ip in ("192.0.2.144", "198.51.100.23", "203.0.113.45"):
        assert is_public_ip(ip, settings)
        assert not is_public_ip(ip, replace(settings, treat_documentation_ips_as_public=False))


def test_configured_internal_network_wins_over_doc_range(settings):
    s = replace(settings, internal_networks=("198.51.100.0/27",))
    assert not is_public_ip("198.51.100.23", s)
    assert is_public_ip("198.51.100.88", s)


@pytest.mark.parametrize(
    ("domain", "internal"),
    [
        ("example.com", True),
        ("shop.example.com", True),
        ("SHOP.EXAMPLE.COM.", True),
        ("fileserver", True),
        ("dc01.corp.local", True),
        ("printer.lan", True),
        ("examp1e-sso.test", False),
        ("notexample.com", False),  # suffix match must respect the dot boundary
        ("example.com.attacker.test", False),
    ],
)
def test_internal_domains(domain, internal, settings):
    assert is_internal_domain(domain, settings) is internal


# ---------------------------------------------------------------------- extraction


def test_ssh_bruteforce_extraction(settings):
    iocs = extract_iocs(load_sample("01"), settings)
    assert by_type(iocs, "ip") == {"203.0.113.45", "10.10.5.21"}
    assert by_type(iocs, "url") == {"http://203.0.113.45/x.sh"}
    assert by_type(iocs, "username") == {"root", "admin", "deploy", "ubuntu", "test"}
    assert by_type(iocs, "hostname") == {"web-prod-01.example.com"}
    external = {i.value for i in iocs if i.external}
    assert external == {"203.0.113.45", "http://203.0.113.45/x.sh"}


def test_powershell_extraction_has_no_false_domains(settings):
    iocs = extract_iocs(load_sample("03"), settings)
    assert by_type(iocs, "domain") == {"cdn-update.example.net"}
    assert by_type(iocs, "sha256") == {
        "f960f20f179e1958c5b9c8ef907013f9c043c4beb3e06d22c47e516a65ece8f2"
    }
    assert by_type(iocs, "username") == {"CORP\\a.chen"}
    assert by_type(iocs, "hostname") == {"FIN-WS-042"}
    # File names and usernames that look like domains must not be extracted as domains.
    values = {i.value.lower() for i in iocs}
    for false_positive in ("a.chen", "winword.exe", "stage2.ps1", "powershell.exe"):
        assert false_positive not in values


def test_phishing_extraction_splits_internal_and_external(settings):
    iocs = extract_iocs(load_sample("06"), settings)
    domains = {i.value: i.external for i in iocs if i.type == "domain"}
    assert domains["login.examp1e-sso.test"] is True
    assert domains["examp1e-sso.test"] is True
    assert domains["login.example.com"] is False
    assert all(not i.external for i in iocs if i.type in {"email", "username", "hostname"})


def test_cidr_ranges_are_not_extracted_as_ips(settings):
    iocs = extract_iocs(load_sample("05"), settings)
    assert by_type(iocs, "ip") == {"10.10.0.50"}
    assert not any(i.external for i in iocs)


def test_extraction_is_deduplicated(settings):
    iocs = extract_iocs(load_sample("08"), settings)
    values = [i.value.lower() for i in iocs]
    assert len(values) == len(set(values))
    assert by_type(iocs, "ip") == {"203.0.113.45", "10.10.5.30"}
