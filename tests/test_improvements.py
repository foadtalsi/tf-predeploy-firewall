"""Tests for scanner improvements (JSON format, fix validation, suppression governance,
finding cap, and redaction)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tfpdf.cli.main import main as cli_main
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Fix
from tfpdf.rules import default_rules, engine, run
from tfpdf.rules.fix import validate_fix
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def test_format_json_outputs_stable_schema_with_fingerprints_and_notes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "db.tf").write_text(
        'resource "aws_db_instance" "prod" {\n'
        '  password = "hunter2-SuperSecret-99"\n'
        "  settings = {\n"
        '    (var.k) = "x"\n'
        '    mode    = "strict"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    code = cli_main(
        [
            "--repo-dir",
            str(tmp_path),
            "--full-repo-scan",
            "--post-comment=false",
            "--format",
            "json",
        ]
    )
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1
    assert data["blocked"] is True
    assert data["summary"]["total"] == len(data["findings"])
    assert any("partially analysed" in note for note in data["notes"])
    first = data["findings"][0]
    assert len(first["fingerprint"]) == 16
    assert first["rule"]
    assert first["severity"]


def test_validate_fix_rejects_broken_hcl_and_accepts_valid_hcl() -> None:
    source = b'resource "aws_db_instance" "prod" {\n  password = "secret"\n}\n'
    good_fix = Fix(start_line=2, end_line=2, lines=["  password = var.prod_password"])
    bad_fix = Fix(start_line=2, end_line=2, lines=["  password = {{{ broken"])
    assert validate_fix(source, good_fix) is True
    assert validate_fix(source, bad_fix) is False


def test_inline_ignore_supports_reason_after_double_dash_and_counts_suppressions(
    kb: KnowledgeBase,
) -> None:
    source = b"""resource "aws_db_instance" "prod" {
  # tf-firewall-ignore: public_exposure -- internal VPC only
  publicly_accessible = true
}
"""
    result = run([ChangedFile(path="rds.tf", head_content=source)], kb, default_rules())
    assert result.suppressed_count >= 1
    assert not any(f.category == "public_exposure" for f in result.findings)


def test_show_suppressed_reports_count_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "rds.tf").write_text(
        'resource "aws_db_instance" "prod" {\n'
        "  # tf-firewall-ignore: public_exposure -- intentional\n"
        "  publicly_accessible = true\n"
        "}\n",
        encoding="utf-8",
    )
    cli_main(
        [
            "--repo-dir",
            str(tmp_path),
            "--full-repo-scan",
            "--post-comment=false",
            "--show-suppressed",
        ]
    )
    err = capsys.readouterr().err
    assert "suppressed by inline or config ignore rules" in err


def test_finding_cap_keeps_highest_severities_and_emits_note(
    kb: KnowledgeBase, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "MAX_FINDINGS", 2)
    source = b"""resource "aws_db_instance" "prod" {
  password            = "hunter2-SuperSecret-99"
  publicly_accessible = true
  skip_final_snapshot = true
  storage_encrypted   = false
}
"""
    result = run([ChangedFile(path="rds.tf", head_content=source)], kb, default_rules())
    assert len(result.findings) == 2
    assert result.findings[0].severity == "critical"
    assert any("finding cap (2) reached" in note for note in result.notes)


def test_redact_masks_quoted_values_in_credential_and_parse_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "broken.tf").write_text(
        'resource "aws_db_instance" "prod" {\n  password = "MyTopSecretValue99"\n}\n',
        encoding="utf-8",
    )
    cli_main(
        [
            "--repo-dir",
            str(tmp_path),
            "--full-repo-scan",
            "--post-comment=false",
            "--format",
            "json",
            "--redact",
        ]
    )
    out = capsys.readouterr().out
    assert "MyTopSecretValue99" not in out
    assert "[REDACTED]" in out
