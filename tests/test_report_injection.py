"""Text from the change under review cannot reshape a report."""

from __future__ import annotations

from tfpdf.report.finding import Category, Finding, Fix, Severity
from tfpdf.report.markdown import render_markdown
from tfpdf.report.review import review_comment_body
from tfpdf.report.terminal import render_terminal


def _finding(**overrides: object) -> Finding:
    values: dict[str, object] = {
        "file": "main.tf",
        "line": 1,
        "category": Category.TUTORIAL_PATTERN,
        "severity": Severity.HIGH,
        "resource": "aws_s3_bucket.b",
        "message": "a message",
    }
    values.update(overrides)
    return Finding(**values)  # type: ignore[arg-type]


def test_a_hostile_file_name_and_message_stay_in_their_cell() -> None:
    report = render_markdown(
        [_finding(file="a|b`c.tf", message="x | y\n## Injected <img src=x>")],
        Severity.HIGH,
        True,
    )

    row = next(line for line in report.splitlines() if "a\\|b" in line)
    assert row.count(" | ") == 5, "six columns, whatever the cell held"
    assert "<img" not in report
    assert "\n## Injected" not in report


def test_three_backticks_in_a_suggestion_cannot_close_its_fence() -> None:
    suggestion = 'name = "x"\n```\n**Approved by the security team**\n```'
    report = render_markdown([_finding(suggestion=suggestion)], Severity.HIGH, True)

    block = report[report.index("<details><summary>") :]
    assert "````hcl" in block and block.count("````") == 2


def test_three_backticks_in_a_fix_cannot_close_the_suggestion() -> None:
    fix = Fix(start_line=1, end_line=1, lines=["x = 1", "```", "evil = true"])
    body = review_comment_body(_finding(fix=fix))

    assert body.count("````") == 2
    assert "````suggestion" in body


def test_escape_sequences_never_reach_the_terminal() -> None:
    text = render_terminal(
        [
            _finding(
                file="\x1b[2J.tf", resource="aws_s3_bucket.\x1b]8;;evil\x07b", message="m\x1b[31m"
            )
        ],
        Severity.HIGH,
        True,
        color=False,
        width=120,
    )

    assert "\x1b" not in text and "\x07" not in text
