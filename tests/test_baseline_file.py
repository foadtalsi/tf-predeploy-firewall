"""The baseline file holds no finding message, is written atomically and privately, and a
malformed one is refused."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from tfpdf import baseline
from tfpdf.report.finding import Category, Finding, Severity


def _finding() -> Finding:
    return Finding(
        file="rds.tf",
        line=3,
        category=Category.TUTORIAL_PATTERN,
        severity=Severity.CRITICAL,
        resource="aws_db_instance.db",
        rule_name="hardcoded_credential",
        message='password = "Sup3r-Secret" is a hardcoded credential',
    )


def test_the_baseline_keeps_no_message_and_is_private(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"

    baseline.write(str(path), [_finding()], "2026-12-02T00:00:00Z")

    text = path.read_text()
    assert "Sup3r-Secret" not in text
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["baseline.json"], "no temporary file left"
    loaded = baseline.load(str(path))
    assert loaded is not None and len(loaded.by_key) == 1


@pytest.mark.parametrize(
    "entries",
    [{"not": "a list"}, ["a string"], [{"category": 1, "resource": "r", "file": "f"}]],
)
def test_a_malformed_baseline_is_refused(tmp_path: Path, entries: object) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"format_version": 2, "entries": entries}))

    with pytest.raises(ValueError):
        baseline.load(str(path))
