"""Command-line interface: ``recon <target>``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from recon_framework import __version__
from recon_framework.config import ConfigError, load_config
from recon_framework.modules import Level, ModuleResult, default_modules
from recon_framework.report import write_reports
from recon_framework.runner import AuthorizationRequiredError, run
from recon_framework.targets import InvalidTargetError, parse_target

__all__ = ["build_parser", "main"]

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_UNAUTHORIZED = 3
EXIT_ALL_FAILED = 4

BANNER = (
    "Only scan systems you own or have written permission to test. "
    "The passive profile sends no packets to the target's hosts."
)


def _csv(value: str) -> set[str]:
    return {part.strip() for part in value.split(",") if part.strip()}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon",
        description="Modular, passive-by-default reconnaissance for authorised targets.",
        epilog=BANNER,
    )
    parser.add_argument("target", nargs="?", help="domain (example.com), IP address or CIDR network")
    parser.add_argument(
        "-p",
        "--profile",
        choices=[level.name.lower() for level in Level],
        help="how much to touch the target (default: passive, or 'profile' from the config)",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="confirm you own the target or have written permission; required for active/intrusive",
    )
    parser.add_argument(
        "-c", "--config", type=Path, default=Path("config.yaml"), help="config file (default: ./config.yaml)"
    )
    parser.add_argument("-o", "--output", type=Path, default=Path("output"), help="output root (default: ./output)")
    parser.add_argument("--only", type=_csv, help="comma-separated modules to run (others are skipped)")
    parser.add_argument("--skip", type=_csv, help="comma-separated modules to skip")
    parser.add_argument("--code-path", type=Path, help="local code you own, for the secret-scanning modules")
    parser.add_argument("--timeout", type=float, help="per-command timeout in seconds (default: 600)")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and commands; run nothing")
    parser.add_argument("--no-report", action="store_true", help="write summary.json only")
    parser.add_argument("--list-modules", action="store_true", help="list modules and exit")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print errors and the final paths")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _list_modules() -> int:
    print(f"{'module':<16} {'level':<10} {'tools':<34} description")
    for m in default_modules():
        tools = ", ".join(m.required_tools()) or "(built in)"
        print(f"{m.name:<16} {m.level.name.lower():<10} {tools:<34} {m.description}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_modules:
        return _list_modules()
    if not args.target:
        parser.print_usage(sys.stderr)
        print("recon: error: a target is required", file=sys.stderr)
        return EXIT_USAGE
    try:
        target = parse_target(args.target)
    except InvalidTargetError as exc:
        print(f"recon: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    modules = default_modules()
    try:
        config = load_config(args.config, {m.name for m in modules})
        profile = Level.parse(args.profile or config.profile or "passive")
    except (ConfigError, ValueError) as exc:
        print(f"recon: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    timeout = args.timeout or config.timeout or 600.0
    outdir = args.output / target.safe_name

    def log(message: str) -> None:
        if not args.quiet:
            print(message)

    def on_result(result: ModuleResult) -> None:
        mark = {"ok": "+", "planned": "~", "partial": "!", "skipped": "-"}.get(result.status, "x")
        extra = f" ({result.detail})" if result.detail else ""
        log(f"[{mark}] {result.name:<16} {result.status}{extra}")
        if args.dry_run:
            for cmd in result.commands:
                log("      $ " + " ".join(cmd))

    log(f"[*] {BANNER}")
    log(f"[*] target={target.value} kind={target.kind.value} profile={profile.name.lower()} output={outdir}")
    try:
        report = run(
            target,
            profile,
            outdir,
            authorized=args.authorized,
            modules=modules,
            enabled=config.is_enabled,
            only=args.only,
            skip=args.skip,
            code_path=args.code_path,
            timeout=timeout,
            options=config.options,
            dry_run=args.dry_run,
            on_result=on_result,
        )
    except AuthorizationRequiredError as exc:
        print(f"recon: refused: {exc}", file=sys.stderr)
        return EXIT_UNAUTHORIZED
    except ValueError as exc:
        print(f"recon: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.dry_run:
        for name, why in report.excluded.items():
            log(f"[ ] {name:<16} not run: {why}")
        return EXIT_OK

    summary = report.to_dict()["summary"]
    print(
        f"[*] subdomains={summary['subdomains']} addresses={summary['addresses']} "
        f"open_ports={summary['open_ports']} live_hosts={summary['live_hosts']} secrets={summary['secrets']}"
    )
    print(f"[*] summary: {outdir / 'summary.json'}")
    if not args.no_report:
        html, md = write_reports(report)
        print(f"[*] report: {html}  ({md.name} alongside)")
    ok = [r for r in report.results if r.status in ("ok", "partial")]
    if report.results and not ok:
        print("recon: warning: no module succeeded (are the tools installed? see install_deps.sh)", file=sys.stderr)
        return EXIT_ALL_FAILED
    return EXIT_OK
