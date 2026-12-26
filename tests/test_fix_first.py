"""The ten problems to fix first, a comment the forge accepts, and the demo the README shows."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.cli import forges
from tfpdf.cli.main import main
from tfpdf.report import Category, Finding, Severity, UncheckedResources
from tfpdf.report.markdown import MAX_COMMENT_LENGTH, render_comment, render_markdown
from tfpdf.report.priority import to_fix_first
from tfpdf.report.terminal import render_terminal

REPOSITORY = Path(__file__).parent.parent


def _finding(
    line: int, severity: Severity, rule_name: str, *, advisory: bool = False, message: str = "wrong"
) -> Finding:
    return Finding(
        file="main.tf",
        line=line,
        category=Category.PUBLIC_EXPOSURE,
        severity=severity,
        resource=f"aws_s3_bucket.b{line}",
        message=message,
        rule_name=rule_name,
        advisory=advisory,
        suggestion="acl = null",
    )


def test_what_blocks_comes_first_then_the_most_severe() -> None:
    findings = [
        _finding(1, Severity.LOW, "low"),
        _finding(2, Severity.CRITICAL, "not_enforced", advisory=True),
        _finding(3, Severity.HIGH, "high"),
        _finding(4, Severity.CRITICAL, "critical"),
    ]
    assert [found.line for found in to_fix_first(findings, Severity.HIGH)] == [4, 3, 2, 1]


def test_a_mistake_made_a_hundred_times_does_not_hide_the_others() -> None:
    findings = [_finding(line, Severity.HIGH, "repeated") for line in range(1, 101)]
    findings += [_finding(200, Severity.HIGH, "other"), _finding(201, Severity.HIGH, "another")]
    first = to_fix_first(findings, Severity.HIGH)
    assert [found.line for found in first] == [1, 200, 201, 2, 3, 4, 5, 6, 7, 8]


@pytest.mark.parametrize("count", [10, 11])
def test_only_a_long_report_names_what_to_fix_first(count: int) -> None:
    findings = [_finding(line, Severity.LOW, "low") for line in range(1, count)]
    findings.append(_finding(count, Severity.HIGH, "high"))
    markdown = render_markdown(findings, Severity.HIGH, True)
    terminal = render_terminal(findings, Severity.HIGH, True, color=False, width=100)
    assert ("The 10 to fix first" in markdown) is (count > 10)
    assert ("The 10 to fix first" in terminal) is (count > 10)
    # Nothing is lost, and nothing is listed twice.
    assert markdown.count("| `main.tf` |") == count


def test_the_problem_that_blocks_is_above_the_fold() -> None:
    findings = [_finding(line, Severity.LOW, "low") for line in range(1, 40)]
    findings.append(_finding(40, Severity.HIGH, "high"))
    above, folded = render_markdown(findings, Severity.HIGH, True).split("<details>", 1)
    assert "aws_s3_bucket.b40`" in above
    assert "30 more finding(s) — 30 low" in folded


@pytest.mark.parametrize("message_length", [10, 300, 3000])
def test_the_comment_fits_whatever_the_number_of_findings(message_length: int) -> None:
    findings = [
        _finding(line, Severity.MEDIUM, "medium", message="x" * message_length)
        for line in range(1, 3000)
    ]
    for line in range(3000, 5000):
        accepted = _finding(line, Severity.HIGH, "accepted")
        accepted.waived = True
        findings.append(accepted)
    findings.append(_finding(5000, Severity.CRITICAL, "critical"))
    unchecked = UncheckedResources({f"aws_type_{number}": 1 for number in range(1500)})

    comment = render_comment(findings, Severity.HIGH, True, unchecked)
    assert len(comment) <= MAX_COMMENT_LENGTH
    assert "aws_s3_bucket.b5000`" in comment.split("<details>", 1)[0]
    assert "more in the JSON report" in comment
    assert comment.count("<details>") == comment.count("</details>")
    # On standard output nothing is left out.
    whole = render_markdown(findings, Severity.HIGH, True, unchecked)
    assert whole.count("| `main.tf` |") == 5000


def test_a_short_comment_is_the_whole_report() -> None:
    findings = [_finding(1, Severity.HIGH, "high")]
    assert render_comment(findings, Severity.HIGH, True) == render_markdown(
        findings, Severity.HIGH, True
    )


def test_a_large_scan_posts_a_comment_the_forge_accepts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    buckets = "".join(
        f'resource "aws_db_instance" "database_{number}" {{\n  publicly_accessible = true\n}}\n'
        for number in range(500)
    )
    (tmp_path / "main.tf").write_text(buckets)
    posted: list[str] = []
    monkeypatch.setattr(forges, "post_to_pr", posted.append)
    monkeypatch.setattr(forges, "post_suggestions", lambda findings: None)
    main(
        ["--repo-dir", str(tmp_path), "--full-repo-scan", "--post-comment", "--format", "markdown"]
    )
    assert len(capsys.readouterr().out) > 65_536
    assert len(posted) == 1
    assert len(posted[0]) <= 65_000


def test_the_readme_shows_what_the_demo_prints(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("COLUMNS", "100")
    demo = str(REPOSITORY / "demo")
    assert main(["--repo-dir", demo, "--full-repo-scan", "--format", "text"]) == 1
    printed = capsys.readouterr().out
    readme = (REPOSITORY / "README.md").read_text(encoding="utf-8")
    shown = readme.split("```text\n", 1)[1].split("```", 1)[0]
    for finding in shown.strip().split("\n\n"):
        assert finding in printed
    assert "19 finding(s) — 2 critical, 4 high, 1 medium, 12 low" in printed
    assert "logs_bucket_or_nothing" not in printed


def test_the_readme_has_no_relative_link() -> None:
    """PyPI shows the README too, where a relative link leads nowhere."""
    readme = (REPOSITORY / "README.md").read_text(encoding="utf-8")
    targets = [part.split(")", 1)[0] for part in readme.split("](")[1:]]
    assert [target for target in targets if not target.startswith("https://")] == []
