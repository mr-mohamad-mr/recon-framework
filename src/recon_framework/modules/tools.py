"""Modules that wrap external tools. Commands are argv lists; no shell is ever involved.

Each module's ``level`` decides which profile runs it:

* passive   - third-party sources and resolvers only (default profile)
* active    - low-volume contact with the target (needs ``--authorized``)
* intrusive - high-volume scans and enumeration (needs ``--authorized``)
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from recon_framework.modules.base import Findings, Level, RunContext, Step, ToolModule
from recon_framework.parsers import (
    parse_dig,
    parse_gitleaks_json,
    parse_hostnames,
    parse_masscan_grepable,
    parse_nmap_hosts_up,
    parse_nmap_normal,
    parse_trufflehog_jsonl,
)
from recon_framework.targets import TargetKind

DEFAULT_SMTP_WORDLIST = "wordlists/SecLists/Usernames/top-usernames-shortlist.txt"
DEFAULT_HARVESTER_SOURCES = "crtsh,hackertarget,otx,rapiddns,urlscan"

DOMAIN = frozenset({TargetKind.DOMAIN})
HOSTS = frozenset({TargetKind.DOMAIN, TargetKind.IP})
ADDRESSES = frozenset({TargetKind.IP, TargetKind.NETWORK})


def _t(ctx: RunContext) -> str:
    return ctx.target.value


def _code(ctx: RunContext) -> str:
    assert ctx.code_path is not None
    return str(ctx.code_path)


def _hosts(ctx: RunContext, path: Path) -> Findings:
    return {"subdomains": parse_hostnames(path.read_text(errors="replace"), ctx.target)}


def _ports(_: RunContext, path: Path) -> Findings:
    return {"open_ports": parse_nmap_normal(path.read_text(errors="replace"))}


def _masscan(_: RunContext, path: Path) -> Findings:
    return {"open_ports": parse_masscan_grepable(path.read_text(errors="replace"))}


def _live(_: RunContext, path: Path) -> Findings:
    return {"live_hosts": parse_nmap_hosts_up(path.read_text(errors="replace"))}


def _dig(_: RunContext, path: Path) -> Findings:
    return {"dns_records": parse_dig(path.read_text(errors="replace"))}


def _gitleaks(_: RunContext, path: Path) -> Findings:
    return {"secrets": parse_gitleaks_json(path.read_text(errors="replace"))}


def _trufflehog(_: RunContext, path: Path) -> Findings:
    return {"secrets": parse_trufflehog_jsonl(path.read_text(errors="replace"))}


DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")


def _dig_args(rrtype: str) -> Callable[[RunContext, Path], list[str]]:
    def build(ctx: RunContext, _: Path) -> list[str]:
        return ["+noall", "+answer", _t(ctx), rrtype]

    return build


# --- passive -----------------------------------------------------------------


class WhoisModule(ToolModule):
    name = "whois"
    description = "Registration data for the domain or IP (whois)."
    level = Level.PASSIVE
    target_kinds = HOSTS
    steps = (Step("whois", lambda ctx, _: [_t(ctx)], "whois.txt"),)


class DnsRecordsModule(ToolModule):
    name = "dns_records"
    description = "A, AAAA, MX, NS, TXT, SOA and CAA records via dig."
    level = Level.PASSIVE
    target_kinds = DOMAIN
    steps = tuple(Step("dig", _dig_args(rr), f"{rr.lower()}.txt", _dig) for rr in DNS_RECORD_TYPES)


class SubfinderModule(ToolModule):
    name = "subfinder"
    description = "Passive subdomain enumeration from public sources (subfinder)."
    level = Level.PASSIVE
    target_kinds = DOMAIN
    steps = (Step("subfinder", lambda ctx, _: ["-d", _t(ctx), "-silent"], "subfinder.txt", _hosts),)


class AmassPassiveModule(ToolModule):
    name = "amass_passive"
    description = "Passive subdomain enumeration (amass enum -passive)."
    level = Level.PASSIVE
    target_kinds = DOMAIN
    steps = (Step("amass", lambda ctx, _: ["enum", "-passive", "-d", _t(ctx)], "amass.txt", _hosts),)


class TheHarvesterModule(ToolModule):
    name = "theharvester"
    description = "Hosts and e-mails from public search sources (theHarvester)."
    level = Level.PASSIVE
    target_kinds = DOMAIN
    steps = (
        Step(
            "theHarvester",
            lambda ctx, _: [
                "-d",
                _t(ctx),
                "-b",
                str(ctx.options.get("theharvester_sources", DEFAULT_HARVESTER_SOURCES)),
            ],
            "theharvester.txt",
            _hosts,
        ),
    )


class ShodanHostModule(ToolModule):
    name = "shodan_host"
    description = "What Shodan already knows about an IP (needs `shodan init <key>`)."
    level = Level.PASSIVE
    target_kinds = frozenset({TargetKind.IP})
    steps = (Step("shodan", lambda ctx, _: ["host", _t(ctx)], "shodan.txt"),)


class GitleaksModule(ToolModule):
    name = "gitleaks"
    description = "Secret scan of your own code path with gitleaks (redacted report)."
    level = Level.PASSIVE
    needs_code_path = True
    steps = (
        Step(
            "gitleaks",
            lambda ctx, out: [
                "detect",
                "--no-git",
                "--source",
                _code(ctx),
                "--report-format",
                "json",
                "--report-path",
                str(out),
                "--redact",
                "--no-banner",
                "--exit-code",
                "0",
            ],
            "gitleaks.json",
            _gitleaks,
            stdout_to_file=False,
        ),
    )


class TrufflehogModule(ToolModule):
    name = "trufflehog"
    description = "Secret scan of your own code path with trufflehog (no live verification)."
    level = Level.PASSIVE
    needs_code_path = True
    steps = (
        Step(
            "trufflehog",
            lambda ctx, _: ["filesystem", _code(ctx), "--json", "--no-verification", "--no-update"],
            "trufflehog.jsonl",
            _trufflehog,
        ),
    )


# --- active (authorised, low volume) -------------------------------------------


class NmapServicesModule(ToolModule):
    name = "nmap_services"
    description = "Service/version scan of nmap's top 1000 TCP ports at normal timing."
    level = Level.ACTIVE
    steps = (
        Step(
            "nmap",
            lambda ctx, out: ["-sV", "--top-ports", "1000", "-T3", "-oN", str(out), _t(ctx)],
            "nmap_services.txt",
            _ports,
            stdout_to_file=False,
        ),
    )


class LiveHostsModule(ToolModule):
    name = "live_hosts"
    description = "Host discovery (nmap -sn) for an IP or CIDR network."
    level = Level.ACTIVE
    target_kinds = ADDRESSES
    steps = (
        Step(
            "nmap", lambda ctx, out: ["-sn", "-oG", str(out), _t(ctx)], "live_hosts.gnmap", _live, stdout_to_file=False
        ),
    )


class WebFingerprintModule(ToolModule):
    name = "web_fingerprint"
    description = "Web technology fingerprint (whatweb, aggression 1) and HTTP title/headers."
    level = Level.ACTIVE
    target_kinds = HOSTS
    steps = (
        Step("whatweb", lambda ctx, _: ["--color=never", "-a", "1", _t(ctx)], "whatweb.txt"),
        Step(
            "nmap",
            lambda ctx, out: [
                "-p",
                "80,443",
                "--script",
                "http-title,http-server-header,http-headers",
                "-oN",
                str(out),
                _t(ctx),
            ],
            "nmap_http.txt",
            _ports,
            stdout_to_file=False,
        ),
    )


# --- intrusive (authorised, high volume) ---------------------------------------


class FullPortScanModule(ToolModule):
    name = "full_port_scan"
    description = "All 65535 TCP ports with version detection (nmap -p-)."
    level = Level.INTRUSIVE
    steps = (
        Step(
            "nmap",
            lambda ctx, out: [
                "-sV",
                "-p-",
                "--min-rate",
                str(int(ctx.options.get("nmap_min_rate", 1000))),
                "-oN",
                str(out),
                _t(ctx),
            ],
            "nmap_full.txt",
            _ports,
            stdout_to_file=False,
        ),
    )


class MasscanModule(ToolModule):
    name = "masscan"
    description = "Fast full-range TCP sweep of an IP or network (masscan does not resolve domains)."
    level = Level.INTRUSIVE
    target_kinds = ADDRESSES
    steps = (
        Step(
            "masscan",
            lambda ctx, out: [
                _t(ctx),
                "-p1-65535",
                "--rate",
                str(int(ctx.options.get("masscan_rate", 1000))),
                "-oG",
                str(out),
            ],
            "masscan.gnmap",
            _masscan,
            stdout_to_file=False,
        ),
    )


class OsFingerprintModule(ToolModule):
    name = "os_fingerprint"
    description = "Operating-system detection (nmap -O, needs root)."
    level = Level.INTRUSIVE
    target_kinds = HOSTS
    steps = (
        Step("nmap", lambda ctx, out: ["-O", "-oN", str(out), _t(ctx)], "nmap_os.txt", _ports, stdout_to_file=False),
    )


class HttpEnumModule(ToolModule):
    name = "http_enum"
    description = "Common web paths brute-force (nmap http-enum script)."
    level = Level.INTRUSIVE
    target_kinds = HOSTS
    steps = (
        Step(
            "nmap",
            lambda ctx, out: ["-p", "80,443", "--script", "http-enum", "-oN", str(out), _t(ctx)],
            "nmap_http_enum.txt",
            _ports,
            stdout_to_file=False,
        ),
    )


class ProtocolEnumModule(ToolModule):
    name = "protocol_enum"
    description = "SMB (enum4linux-ng), SNMP (public community) and SMTP VRFY user enumeration."
    level = Level.INTRUSIVE
    target_kinds = HOSTS
    steps = (
        Step("enum4linux-ng", lambda ctx, _: ["-A", _t(ctx)], "enum4linux.txt"),
        Step("snmpwalk", lambda ctx, _: ["-c", "public", "-v1", _t(ctx)], "snmpwalk.txt"),
        Step(
            "smtp-user-enum",
            lambda ctx, _: [
                "-M",
                "VRFY",
                "-U",
                str(ctx.options.get("smtp_wordlist", DEFAULT_SMTP_WORDLIST)),
                "-t",
                _t(ctx),
            ],
            "smtp_user_enum.txt",
        ),
    )
