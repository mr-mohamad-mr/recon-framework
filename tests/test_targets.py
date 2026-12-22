from __future__ import annotations

import pytest

from recon_framework.targets import InvalidTargetError, TargetKind, parse_target


@pytest.mark.parametrize(
    ("raw", "value", "kind"),
    [
        ("example.com", "example.com", TargetKind.DOMAIN),
        ("  Sub.Example.COM.  ", "sub.example.com", TargetKind.DOMAIN),
        ("bücher.example", "xn--bcher-kva.example", TargetKind.DOMAIN),
        ("xn--bcher-kva.example", "xn--bcher-kva.example", TargetKind.DOMAIN),
        ("192.0.2.10", "192.0.2.10", TargetKind.IP),
        ("2001:DB8::1", "2001:db8::1", TargetKind.IP),
        ("192.0.2.77/24", "192.0.2.0/24", TargetKind.NETWORK),
        ("2001:db8::/64", "2001:db8::/64", TargetKind.NETWORK),
    ],
)
def test_valid_targets(raw: str, value: str, kind: TargetKind) -> None:
    target = parse_target(raw)
    assert target.value == value
    assert target.kind is kind
    assert str(target) == value


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",  # single label
        "../../tmp/pwn",  # regression: 1.x created output/../../tmp/pwn
        "..",
        "example.com/../../etc",
        "-oN/tmp/owned",  # regression: option injection into nmap/whois
        "--script=evil",
        "example.com; rm -rf ~",
        "$(id).example.com",
        "exa mple.com",
        "http://example.com",
        "example.123",
        "-bad.example.com",
        "bad-.example.com",
        "a" * 64 + ".com",
        ("a" * 60 + ".") * 5 + "com",
        "192.0.2.300/24",
    ],
)
def test_invalid_targets_are_rejected(raw: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(raw)


def test_non_string_rejected() -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(None)  # type: ignore[arg-type]


def test_safe_name_never_contains_path_separators() -> None:
    assert parse_target("10.0.0.0/8").safe_name == "10.0.0.0_8"
    assert parse_target("2001:db8::/64").safe_name == "2001-db8--_64"
    assert "/" not in parse_target("example.com").safe_name


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", True),
        ("WWW.Example.com.", True),
        ("*.api.example.com", True),
        ("evil-example.com", False),
        ("example.com.attacker.net", False),
        ("notexample.com", False),
        ("", False),
    ],
)
def test_in_scope(host: str, expected: bool) -> None:
    assert parse_target("example.com").in_scope(host) is expected


def test_ip_target_has_no_hostname_scope() -> None:
    assert parse_target("192.0.2.1").in_scope("example.com") is False
