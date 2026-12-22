"""HTML and Markdown reports.

Raw tool output is attacker-influenced (HTTP titles, banners, TXT records), so the
HTML template is rendered with autoescaping on. Never mark tool output ``|safe``.
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from recon_framework.runner import RunReport

__all__ = ["MAX_RAW_BYTES", "render_html", "render_markdown", "write_reports"]

MAX_RAW_BYTES = 200_000


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("recon_framework", "templates"),
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _raw_outputs(report: RunReport) -> dict[str, str]:
    raw: dict[str, str] = {}
    for result in report.results:
        for artifact in result.artifacts:
            path = Path(artifact)
            try:
                data = path.read_bytes()[:MAX_RAW_BYTES]
            except OSError:
                continue
            raw[f"{result.name}/{path.name}"] = data.decode("utf-8", errors="replace")
    return raw


def render_html(report: RunReport) -> str:
    data = report.to_dict()
    return _env().get_template("report.html.j2").render(report=data, raw_outputs=_raw_outputs(report))


def render_markdown(report: RunReport) -> str:
    data = report.to_dict()
    s = data["summary"]
    lines = [
        f"# Recon report: {data['target']}",
        "",
        f"- Profile: **{data['profile']}**  ",
        f"- Started: {data['started_at']} / finished: {data['finished_at']} (UTC)  ",
        f"- Tool: recon-framework {data['version']}",
        "",
        "## Summary",
        "",
        "| Subdomains | Addresses | Open ports | Live hosts | Secrets |",
        "|---:|---:|---:|---:|---:|",
        f"| {s['subdomains']} | {s['addresses']} | {s['open_ports']} | {s['live_hosts']} | {s['secrets']} |",
        "",
        "## Modules",
        "",
        "| Module | Level | Status | Detail |",
        "|---|---|---|---|",
    ]
    for m in data["modules"]:
        detail = str(m["detail"]).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {m['name']} | {m['level']} | {m['status']} | {detail} |")
    if data["excluded"]:
        lines += ["", "## Not run", ""]
        lines += [f"- `{name}`: {why}" for name, why in data["excluded"].items()]
    findings = data["findings"]
    if findings.get("subdomains"):
        lines += ["", "## Subdomains", ""] + [f"- {h}" for h in findings["subdomains"]]
    if findings.get("open_ports"):
        lines += ["", "## Open ports", ""]
        for p in findings["open_ports"]:
            host = f"{p['host']} " if p.get("host") else ""
            lines.append(f"- {host}{p['port']}/{p['proto']} {p.get('service', '')} {p.get('version', '')}".rstrip())
    if findings.get("secrets"):
        lines += ["", "## Secrets (redacted)", ""]
        for f in findings["secrets"]:
            lines.append(f"- [{f['tool']}] {f['rule']} in `{f['file']}`:{f['line']}")
    return "\n".join(lines) + "\n"


def write_reports(report: RunReport) -> tuple[Path, Path]:
    html_path = report.outdir / "report.html"
    md_path = report.outdir / "report.md"
    html_path.write_text(render_html(report), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return html_path, md_path
