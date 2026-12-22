# Contributing

Thanks for helping improve recon-framework.

## Setup

```bash
git clone https://github.com/mr-mohamad-mr/recon-framework.git
cd recon-framework
uv sync                 # or: python -m venv .venv && pip install -e . pytest pytest-cov ruff mypy types-PyYAML
```

## Before opening a pull request

```bash
uv run ruff format .
uv run ruff check .
uv run mypy
uv run pytest --cov
shellcheck core.sh install_deps.sh
```

CI runs the same checks on Python 3.10 to 3.13 and builds the Docker image.

## Ground rules

- **Passive by default.** A new module that sends traffic to the target must be `Level.ACTIVE` or
  `Level.INTRUSIVE`, so it only runs with `--authorized`.
- **No shell.** Build commands as argv lists in a `Step`; never interpolate into a shell string.
- **Parsers are pure functions** in `parsers.py` with a fixture-based test in `tests/fixtures/`.
- **Every bug fix gets a regression test** that fails without the fix.
- **Never commit real secrets**, even in tests: build sample tokens at run time.
- Add a line under `## [Unreleased]` in `CHANGELOG.md`.
