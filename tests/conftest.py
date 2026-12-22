from __future__ import annotations

import json
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

FAKE_TOOL = """\
#!{python}
# Fake external tool for tests: records its argv, writes canned output, exits with a set code.
import json, os, sys, time
name = os.path.basename(sys.argv[0])
log = os.environ.get("FAKE_TOOL_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps([name] + sys.argv[1:]) + "\\n")
sleep = float({sleep!r})
if sleep:
    time.sleep(sleep)
content = {content!r}
args = sys.argv[1:]
written = False
for flag in ("-oN", "-oG", "--report-path"):
    if flag in args:
        with open(args[args.index(flag) + 1], "w", encoding="utf-8") as fh:
            fh.write(content)
        written = True
if not written:
    sys.stdout.write(content)
sys.stderr.write({stderr!r})
sys.exit({exit_code})
"""


@pytest.fixture
def fixture_text() -> Callable[[str], str]:
    def read(name: str) -> str:
        return (FIXTURES / name).read_text(encoding="utf-8")

    return read


@pytest.fixture
def fake_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., Path]:
    """Create fake executables in a private PATH (the real PATH is hidden)."""
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    log = tmp_path / "calls.jsonl"
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("FAKE_TOOL_LOG", str(log))

    def make(name: str, content: str = "", *, exit_code: int = 0, sleep: float = 0.0, stderr: str = "") -> Path:
        path = bindir / name
        path.write_text(
            FAKE_TOOL.format(python=sys.executable, content=content, exit_code=exit_code, sleep=sleep, stderr=stderr),
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return path

    make.log = log  # type: ignore[attr-defined]
    return make


def read_calls(log: Path) -> list[list[str]]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def calls(tmp_path: Path) -> Callable[[], list[list[str]]]:
    return lambda: read_calls(tmp_path / "calls.jsonl")


@pytest.fixture(autouse=True)
def _isolate_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test runs in its own empty directory, so ./config.yaml and ./output never leak in."""
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
