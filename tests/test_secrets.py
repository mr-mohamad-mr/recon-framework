from __future__ import annotations

from pathlib import Path

import pytest

from recon_framework.secrets import RULES, redact, scan_path, scan_text

# Synthetic tokens assembled at run time so this file never contains a real-looking secret.
SAMPLES = {
    "aws-access-key-id": "AKIA" + "Q" * 16,
    "github-token": "ghp_" + "a1" * 18,
    "gitlab-token": "glpat-" + "x" * 20,
    "slack-token": "xoxb-" + "1234567890-abcdef",
    "google-api-key": "AIza" + "B" * 35,
    "stripe-live-key": "sk_live_" + "c" * 24,
    "private-key-block": "-----BEGIN OPENSSH PRIVATE KEY-----",
}


@pytest.mark.parametrize(("rule", "token"), sorted(SAMPLES.items()))
def test_each_rule_detects_its_token(rule: str, token: str) -> None:
    findings = scan_text(f"value = '{token}'\n", "settings.py")
    assert [f.rule for f in findings] == [rule]
    assert findings[0].line == 1
    assert findings[0].file == "settings.py"


def test_every_rule_has_a_sample() -> None:
    assert set(RULES) - {"slack-webhook", "openai-api-key"} == set(SAMPLES)


@pytest.mark.parametrize(
    "text",
    ["AKIA123", "ghp_short", "sk_test_" + "c" * 24, "password = 'hunter2'", "-----BEGIN PUBLIC KEY-----"],
)
def test_no_false_positive(text: str) -> None:
    assert scan_text(text) == []


def test_redaction_hides_the_secret() -> None:
    token = SAMPLES["aws-access-key-id"]
    finding = scan_text(token)[0]
    assert token not in finding.preview
    assert finding.preview == "AKIA…(20 chars)"
    assert redact("short") == "…(5 chars)"


def test_scan_path_skips_git_binary_and_reports_relative_paths(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("\n\nKEY = '" + SAMPLES["github-token"] + "'\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(SAMPLES["aws-access-key-id"])
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + SAMPLES["aws-access-key-id"].encode())
    findings = scan_path(tmp_path)
    assert [(f.rule, f.file, f.line) for f in findings] == [("github-token", "src/app.py", 3)]


def test_scan_single_file(tmp_path: Path) -> None:
    f = tmp_path / ".env"
    f.write_text("STRIPE=" + SAMPLES["stripe-live-key"])
    assert [x.file for x in scan_path(f)] == [".env"]
