# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-22

A rewrite of the orchestration layer as a typed, tested Python package. The tools it drives are the
same; how they are selected, run and reported is new.

### Added

- `recon` command-line tool (`pip install .`, `python -m recon_framework`) with `--profile`,
  `--authorized`, `--only`, `--skip`, `--code-path`, `--dry-run`, `--list-modules`, `--timeout`,
  `--no-report`, `--quiet` and documented exit codes.
- Three profiles: **passive** (default), **active** and **intrusive**. The last two refuse to run
  without `--authorized`.
- Built-in passive modules that need no external tools: `dns_resolve`, `crtsh` (Certificate
  Transparency, retries crt.sh 5xx errors) and `leak_scanner` (redacting secret scanner for a local
  code path).
- Parsers for nmap, masscan, nmap host discovery, dig, subdomain tools, crt.sh, gitleaks and
  trufflehog; one merged, de-duplicated `summary.json` per run.
- Markdown report alongside the HTML report; the HTML report lists every module's status and why
  excluded modules did not run.
- 130+ tests (unit, fake-executable integration, CLI end-to-end), `ruff`, `mypy --strict`,
  `shellcheck`, `pip-audit`, a multi-stage Dockerfile, GitHub Actions CI and release workflows,
  Dependabot, `CONTRIBUTING.md` and `SECURITY.md`.

### Changed

- External tools run as argv lists without a shell, with a per-command timeout, and each module
  writes into its own `output/<target>/<module>/` folder.
- Subdomain results are filtered to the target domain and normalised (lower case, wildcard and
  trailing dot removed).
- Default rates are conservative: top-1000 ports for the active scan, masscan at 1,000 pps.
- `config.yaml` has a new layout (`profile`, `timeout`, `modules`, `options`); the 1.x `tools:`
  layout is still read and mapped onto the new modules.
- `core.sh` is now a thin wrapper around the CLI; `install_deps.sh` installs packages one by one,
  pins Go tool versions and installs the current Go release when Go is missing.
- LICENSE now names the author (Mamad Mirza) instead of a placeholder.

### Fixed

- **Stored XSS in the HTML report**: raw tool output (HTTP titles, banners, TXT records) was rendered
  with Jinja2 autoescaping off. Autoescaping is now on and the page carries a restrictive CSP.
- **Path traversal through the target**: `./core.sh ../../../tmp/x` created directories outside
  `output/`. Targets are now validated as domain, IP or CIDR.
- **Option injection through the target**: a target starting with `-` was passed to nmap, whois and
  others as an option. Such targets are rejected.
- `config.yaml` was never read, so disabling a tool had no effect.
- Every module was reported as "Completed" even when its tools were missing or failed; statuses are
  now `ok`, `partial`, `failed`, `timeout` or `skipped` with the reason.
- `cat $OUTDIR/*.txt > $OUTDIR/<module>.txt` mixed every earlier module's output (and earlier
  aggregates) into each module's result.
- The code-secret modules scanned the framework's own directory instead of a user-supplied path.
- `live_hosts` appended `/24` to domain names, and masscan was run against domain names it cannot
  resolve.
- The nmap parser ignored UDP ports and returned ports in random order; subdomain lists kept blank
  lines.
- `core.sh` and `install_deps.sh` were committed without the executable bit.
- `install_deps.sh` aborted on the non-existent apt package `snmpwalk`, installed the legacy
  Python truffleHog 2 instead of trufflehog 3, downloaded a RustScan asset name that does not exist
  under `latest`, and installed Go 1.21, which is too old for current subfinder.

### Removed

- The `traffic_sniffer` and Python `web_recon` plugins, which only printed a message. The 1.x
  `traffic_sniffer: {enabled: ...}` key is accepted with a warning.
- The RustScan, fping and netdiscover steps (covered by nmap and masscan) and the shell modules,
  plugins and scripts they lived in (`modules/*.sh`, `plugins/*.py`, `parse_results.py`,
  `utils/report_generator.py`).
- IDE project files (`.idea/`) from version control.

## [1.0] - 2025-03-29

- Initial shell-based release.

[2.0.0]: https://github.com/mr-mohamad-mr/recon-framework/compare/v1.0...v2.0.0
[1.0]: https://github.com/mr-mohamad-mr/recon-framework/releases/tag/v1.0
