# 🔍 Recon Framework

[![CI](https://github.com/mr-mohamad-mr/recon-framework/actions/workflows/ci.yml/badge.svg)](https://github.com/mr-mohamad-mr/recon-framework/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mr-mohamad-mr/recon-framework)](https://github.com/mr-mohamad-mr/recon-framework/releases)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![Typed](https://img.shields.io/badge/typing-mypy%20strict-informational)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A modular reconnaissance framework for **authorised** security testing: bug-bounty scopes, your own
infrastructure, and red-team engagements with written permission. It is **passive by default**: the
default profile only talks to third-party data sources (Certificate Transparency, DNS resolvers,
WHOIS, public subdomain sources) and never sends a packet to the target's hosts.

It drives the tools you already use (subfinder, amass, nmap, masscan, gitleaks, trufflehog, ...),
runs them safely (no shell, validated targets, timeouts), parses their output into one JSON summary,
and renders an HTML and Markdown report.

```console
$ recon example.com
[*] Only scan systems you own or have written permission to test. The passive profile sends no packets to the target's hosts.
[*] target=example.com kind=domain profile=passive output=output/example.com
[+] dns_resolve      ok
[+] crtsh            ok
[-] dns_records      skipped (dig not installed)
...
[*] subdomains=7 addresses=2 open_ports=0 live_hosts=0 secrets=0
[*] summary: output/example.com/summary.json
[*] report: output/example.com/report.html  (report.md alongside)
```

## ⚖️ Ethics and scope (read this first)

- **Only scan what you own or have written permission to test.** Unauthorised scanning is illegal in
  many countries and against the rules of every bug-bounty programme.
- **Passive is the default.** `active` and `intrusive` profiles refuse to run unless you add
  `--authorized`, which is your statement that the target is in scope.
- **Respect programme rules.** Many bug-bounty programmes forbid high-rate scanning; the intrusive
  profile (full port range, masscan, user enumeration) is off unless you ask for it, and masscan's
  rate defaults to 1,000 pps instead of 10,000.
- **Ownership before testing.** Subdomain output is filtered to the target domain, so look-alike
  hosts such as `evil-example.com` or `example.com.attacker.net` never enter your results. Still
  verify ownership of every asset before testing it.
- **Secrets stay redacted.** The secret scanners only read a local `--code-path` you own, run
  without live verification, and store redacted matches.

## 🚀 Quick start

```bash
git clone https://github.com/mr-mohamad-mr/recon-framework.git
cd recon-framework
python3 -m pip install .        # or: pipx install .   /   uv tool install .
recon --list-modules            # what is available, and which tools each module needs
recon example.com               # passive recon
```

The built-in modules (`dns_resolve`, `crtsh`, `leak_scanner`) need only Python. Install external tools
for more coverage; missing tools are reported as `skipped`, never as "completed":

```bash
./install_deps.sh               # apt tools + pinned Go tools (subfinder, gitleaks, amass, trufflehog)
./install_deps.sh --wordlists   # also clone SecLists into ./wordlists
```

### Docker

```bash
docker build -t recon-framework .
docker run --rm -v "$PWD/output:/work/output" recon-framework example.com
```

The image ships subfinder, gitleaks, whois, dig and nmap, and runs as a non-root user.

### Legacy entry point

`./core.sh <target> [options]` still works and forwards to the Python CLI.

## 🧭 Usage

```text
recon TARGET [--profile passive|active|intrusive] [--authorized]
             [--only m1,m2] [--skip m1,m2] [--code-path PATH]
             [-c config.yaml] [-o output] [--timeout SECONDS]
             [--dry-run] [--no-report] [-q] [--list-modules] [--version]
```

`TARGET` is a domain (`example.com`, IDN allowed), an IP address, or a CIDR network (`192.0.2.0/24`).
Anything else, including paths, URLs, shell metacharacters and values starting with `-`, is rejected
before any command is built.

| Example | What it does |
|---|---|
| `recon example.com` | Passive recon of a domain |
| `recon example.com --dry-run` | Print the plan and every command; run nothing |
| `recon example.com --only crtsh,subfinder` | Run just those modules |
| `recon example.com --code-path ../my-app` | Also scan your own code for leaked secrets |
| `recon scanme.example.com -p active --authorized` | Add a top-1000 service scan and web fingerprint |
| `recon 192.0.2.0/28 -p intrusive --authorized` | Host discovery, full port range, masscan, OS detection |

Exit codes: `0` success, `2` invalid target/config/usage, `3` active profile without `--authorized`,
`4` every selected module failed or was skipped.

## 🧩 Modules and profiles

Each module declares its level; a profile runs every module up to its own level. The detectability
column follows the Low/Medium/High tagging used in external red-team OSINT methodology.

| Module | Level | Tools | Targets | Detectability |
|---|---|---|---|---|
| `dns_resolve` | passive | built in | domain | Low (resolver only) |
| `crtsh` | passive | built in | domain | Low (crt.sh) |
| `dns_records` | passive | `dig` | domain | Low |
| `whois` | passive | `whois` | domain, IP | Low |
| `subfinder` | passive | `subfinder` | domain | Low |
| `amass_passive` | passive | `amass` | domain | Low |
| `theharvester` | passive | `theHarvester` | domain | Low |
| `shodan_host` | passive | `shodan` | IP | Low |
| `leak_scanner` | passive | built in | `--code-path` | none (local) |
| `gitleaks` | passive | `gitleaks` | `--code-path` | none (local) |
| `trufflehog` | passive | `trufflehog` | `--code-path` | none (local) |
| `live_hosts` | active | `nmap -sn` | IP, network | Medium |
| `nmap_services` | active | `nmap -sV --top-ports 1000` | any | Medium/High |
| `web_fingerprint` | active | `whatweb -a 1`, `nmap` http scripts | domain, IP | Medium |
| `full_port_scan` | intrusive | `nmap -sV -p-` | any | High |
| `masscan` | intrusive | `masscan` | IP, network | High |
| `os_fingerprint` | intrusive | `nmap -O` (root) | domain, IP | High |
| `http_enum` | intrusive | `nmap --script http-enum` | domain, IP | High |
| `protocol_enum` | intrusive | `enum4linux-ng`, `snmpwalk`, `smtp-user-enum` | domain, IP | High |

## 🏗️ Architecture

```mermaid
flowchart LR
    CLI["recon CLI<br/>(cli.py)"] --> T["parse_target()<br/>domain / IP / CIDR"]
    CLI --> C["load_config()<br/>config.yaml (v1 + v2)"]
    T --> P["plan_modules()<br/>profile · target kind · config · --only/--skip"]
    C --> P
    P -->|passive| B["Built-in modules<br/>dns_resolve · crtsh · leak_scanner"]
    P -->|passive / active / intrusive| X["Tool modules<br/>argv lists, no shell, timeouts"]
    X --> R["parsers.py<br/>nmap · masscan · hostnames · dig · gitleaks · trufflehog"]
    B --> F[("findings<br/>merged + de-duplicated")]
    R --> F
    F --> S["summary.json"]
    F --> H["report.html (autoescaped, CSP)<br/>report.md"]
```

```text
src/recon_framework/
├── cli.py            argument parsing, exit codes, progress output
├── targets.py        target validation and scope matching
├── config.py         config.yaml loader (v2 layout + legacy v1 "tools:" layout)
├── runner.py         module selection, authorisation gate, run loop, summary.json
├── modules/
│   ├── base.py       Module / ToolModule / Step contract and the subprocess runner
│   ├── builtin.py    pure-Python passive modules
│   └── tools.py      external-tool modules, grouped by level
├── parsers.py        pure functions: raw tool output -> structured findings
├── secrets.py        regex secret scanner with redaction
├── report.py         HTML (Jinja2, autoescape) and Markdown reports
└── templates/report.html.j2
```

Each run writes into `output/<target>/`:

```text
output/example.com/
├── summary.json          findings, per-module status/commands/artifacts, what was not run and why
├── report.html
├── report.md
├── crtsh/crtsh.json
├── subfinder/subfinder.txt
└── nmap_services/nmap_services.txt   (+ <file>.stderr when a tool wrote to stderr)
```

### Writing a module

```python
from recon_framework.modules.base import Level, Step, ToolModule
from recon_framework.targets import TargetKind


class DnsxModule(ToolModule):
    name = "dnsx"
    description = "Resolve discovered hosts with dnsx."
    level = Level.PASSIVE
    target_kinds = frozenset({TargetKind.DOMAIN})
    steps = (Step("dnsx", lambda ctx, _: ["-d", ctx.target.value, "-silent"], "dnsx.txt"),)
```

Register it in `modules/__init__.py:default_modules()`, add it to `config.yaml`, and add a test that
runs it against a fake executable (see `tests/conftest.py::fake_bin`).

## ⚙️ Configuration

`config.yaml` (all keys optional; `-c` picks another file):

```yaml
profile: passive          # passive | active | intrusive (active ones still need --authorized)
timeout: 600              # seconds per external command
modules:
  amass_passive: {enabled: false}
options:
  theharvester_sources: crtsh,hackertarget,otx,rapiddns,urlscan
  nmap_min_rate: 1000
  masscan_rate: 1000
  smtp_wordlist: wordlists/SecLists/Usernames/top-usernames-shortlist.txt
```

The 1.x layout (`tools: {dns_enum: {enabled: false}}`) is still read and mapped onto the new modules.

## 🧪 Development

```bash
uv sync                          # creates .venv with the dev group
uv run pytest --cov              # 130+ tests, coverage gate at 85%
uv run ruff check . && uv run ruff format --check .
uv run mypy                      # strict
shellcheck core.sh install_deps.sh
```

Tests never touch the network or real scanners: external tools are replaced by fake executables on
a private `PATH`, and crt.sh/DNS are injected. CI runs lint, strict typing, shellcheck, the test
matrix on Python 3.10 to 3.13, a wheel build and smoke test, `pip-audit`, and a Docker build and
smoke test on every pull request.

See [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## 🧠 Agent skills used for this release

Version 2.0.0 was built with help from these skills from the
[agent skills index](https://github.com/mr-mohamad-mr/agent-skills-index):

| Skill | Source | What it shaped |
|---|---|---|
| `osint-methodology` | elementalsouls/Claude-BugHunter | Passive-by-default posture, authorisation gate, Low/Medium/High detectability tags, safe masscan defaults |
| `recon-scope-triage` | elementalsouls/Claude-BugHunter | Scope filtering of hostnames so look-alike domains never enter results |
| `security-review` | getsentry/skills | Review of 1.x: stored XSS in the report, path traversal and option injection via the target |
| `python-project-structure` | wshobson/agents | `src/` layout and the module/runner/parser split |
| `python-packaging` | wshobson/agents | `pyproject.toml`, console script, package data, sdist/wheel |
| `modern-python` | trailofbits/skills | uv, dependency groups, ruff, pip-audit, shellcheck in CI |
| `ruff` | astral-sh/agent-plugins | Lint rule selection (incl. bandit `S` rules) and formatting |
| `python-type-safety` | wshobson/agents | `mypy --strict` clean code and `py.typed` |
| `python-testing-patterns` | wshobson/agents | Fixtures, parametrised tests, fake-executable harness, regression tests |
| `github-actions-templates` | wshobson/agents | CI matrix, least-privilege permissions, concurrency, caching, release workflow |
| `multi-stage-dockerfile` | github/awesome-copilot | Go-tools / wheel / runtime stages, non-root user, `.dockerignore` |
| `changelog-automation` | wshobson/agents | Keep a Changelog format and SemVer for this release |
| `docs-generator` | zhaoxuya520/reverse-skill | Task-oriented README with progressive disclosure |

## 📄 License

MIT © Mamad Mirza. See [LICENSE](LICENSE).
