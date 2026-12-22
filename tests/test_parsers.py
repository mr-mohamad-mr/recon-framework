from __future__ import annotations

from collections.abc import Callable

from recon_framework.parsers import (
    parse_crtsh_json,
    parse_dig,
    parse_gitleaks_json,
    parse_hostnames,
    parse_masscan_grepable,
    parse_nmap_hosts_up,
    parse_nmap_normal,
    parse_trufflehog_jsonl,
)
from recon_framework.targets import parse_target

EXAMPLE = parse_target("example.com")


def test_nmap_open_ports_only_sorted_and_deduplicated(fixture_text: Callable[[str], str]) -> None:
    ports = parse_nmap_normal(fixture_text("nmap_normal.txt"))
    assert [(p["port"], p["proto"]) for p in ports] == [
        (22, "tcp"),
        (53, "udp"),
        (80, "tcp"),
        (9929, "tcp"),
        (31337, "tcp"),
    ]
    assert ports[0]["service"] == "ssh"
    assert ports[0]["version"].startswith("OpenSSH 6.6.1p1")
    assert ports[-1]["version"] == ""


def test_nmap_filtered_port_is_not_open(fixture_text: Callable[[str], str]) -> None:
    assert 25 not in {p["port"] for p in parse_nmap_normal(fixture_text("nmap_normal.txt"))}


def test_nmap_empty() -> None:
    assert parse_nmap_normal("") == []


def test_masscan(fixture_text: Callable[[str], str]) -> None:
    ports = parse_masscan_grepable(fixture_text("masscan.gnmap"))
    assert [(p["host"], p["port"]) for p in ports] == [("192.0.2.10", 22), ("192.0.2.10", 443), ("192.0.2.11", 80)]


def test_nmap_hosts_up(fixture_text: Callable[[str], str]) -> None:
    assert parse_nmap_hosts_up(fixture_text("nmap_sn.gnmap")) == ["192.0.2.1", "192.0.2.5"]


def test_hostnames_are_scoped_normalised_and_unique(fixture_text: Callable[[str], str]) -> None:
    hosts = parse_hostnames(fixture_text("subfinder.txt"), EXAMPLE)
    assert hosts == ["api.example.com", "dev.example.com", "example.com", "mail.example.com", "www.example.com"]
    # regression: 1.x kept blank lines and every unrelated host the tools printed
    assert "" not in hosts
    assert all(not h.endswith(("attacker.net", "evil-example.com", "notexample.com")) for h in hosts)


def test_hostnames_found_inside_noisy_text() -> None:
    text = "[*] Found: shop.example.com (FQDN) --> a_record --> 192.0.2.1 (IPAddress)\nfoo@example.com"
    assert parse_hostnames(text, EXAMPLE) == ["example.com", "shop.example.com"]


def test_crtsh(fixture_text: Callable[[str], str]) -> None:
    assert parse_crtsh_json(fixture_text("crtsh.json"), EXAMPLE) == [
        "example.com",
        "shop.example.com",
        "www.example.com",
    ]


def test_crtsh_bad_input() -> None:
    assert parse_crtsh_json("<html>502 Bad Gateway</html>", EXAMPLE) == []
    assert parse_crtsh_json("", EXAMPLE) == []
    assert parse_crtsh_json('{"not": "a list"}', EXAMPLE) == []


def test_dig(fixture_text: Callable[[str], str]) -> None:
    records = parse_dig(fixture_text("dig_mx.txt"))
    assert records == [
        {"name": "example.com", "type": "MX", "value": "10 mail.example.com."},
        {"name": "example.com", "type": "MX", "value": "20 backup-mx.example.com."},
        {"name": "example.com", "type": "TXT", "value": '"v=spf1 -all"'},
    ]


def test_gitleaks(fixture_text: Callable[[str], str]) -> None:
    found = parse_gitleaks_json(fixture_text("gitleaks.json"))
    assert found == [
        {"tool": "gitleaks", "rule": "aws-access-token", "file": "config/settings.py", "line": 12},
        {"tool": "gitleaks", "rule": "github-pat", "file": "scripts/deploy.sh", "line": 3},
    ]
    assert parse_gitleaks_json("not json") == []
    assert parse_gitleaks_json("{}") == []


def test_trufflehog_never_copies_raw_secret(fixture_text: Callable[[str], str]) -> None:
    found = parse_trufflehog_jsonl(fixture_text("trufflehog.jsonl"))
    assert found == [{"tool": "trufflehog", "rule": "Stripe", "file": "app/.env", "line": 4, "verified": False}]
    assert "sk_live" not in repr(found)
