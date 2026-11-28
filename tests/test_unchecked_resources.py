"""The informational line naming resources no schema pack could check."""

from __future__ import annotations

import json

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.report import (
    TRIAL_URL,
    UncheckedResources,
    render_code_quality,
    render_markdown,
    render_sarif,
    render_terminal,
)
from tfpdf.report.finding import Category, Finding, Severity
from tfpdf.rules import default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


_UNCHECKED = UncheckedResources(
    resources_by_type={"aws_totally_unlisted_thing": 3, "aws_other_unlisted_thing": 1}
)


def _finding() -> Finding:
    return Finding(
        file="main.tf",
        line=1,
        category=Category.PUBLIC_EXPOSURE,
        severity=Severity.HIGH,
        resource="aws_s3_bucket.x",
        message="m",
        rule_name="public_data_store",
    )


def test_the_engine_counts_unchecked_resources_by_type(kb: KnowledgeBase) -> None:
    head = (
        b'resource "aws_totally_unlisted_thing" "a" {}\n'
        b'resource "aws_totally_unlisted_thing" "b" {}\n'
        b'resource "aws_s3_bucket" "c" {\n  bucket = "example"\n}\n'
    )

    result = run([ChangedFile(path="main.tf", head_content=head)], kb, default_rules())

    assert result.unchecked_resources_by_type == {"aws_totally_unlisted_thing": 2}
    assert any("2 resource(s) of 1 type(s)" in note for note in result.notes)


def test_the_pr_comment_counts_resources_and_lists_types_most_first() -> None:
    body = render_markdown([_finding()], Severity.HIGH, False, _UNCHECKED)

    assert "4 resource(s) (2 type(s)) not checked against a provider schema" in body
    assert "outside the free schema pack" in body
    assert body.index("`aws_totally_unlisted_thing` (3)") < body.index(
        "`aws_other_unlisted_thing` (1)"
    )
    assert TRIAL_URL in body
    assert "does not change the result" in body


def test_a_clean_pr_comment_still_says_what_was_not_checked() -> None:
    body = render_markdown([], Severity.HIGH, False, _UNCHECKED)

    assert "No risk patterns detected" in body
    assert "4 resource(s) (2 type(s)) not checked" in body


def test_a_licensed_scan_gets_no_trial_link() -> None:
    licensed = UncheckedResources(resources_by_type={"aws_rare_thing": 1}, licensed=True)

    body = render_markdown([], Severity.HIGH, False, licensed)
    terminal = render_terminal([], Severity.HIGH, False, color=False, unchecked=licensed)

    assert "not in the loaded schema packs" in body
    assert TRIAL_URL not in body
    assert TRIAL_URL not in terminal


def test_nothing_is_added_when_every_resource_was_checked() -> None:
    with_empty = render_markdown([_finding()], Severity.HIGH, False, UncheckedResources())
    without = render_markdown([_finding()], Severity.HIGH, False)

    assert with_empty == without
    assert "not checked" not in without


def test_the_terminal_summary_is_one_short_paragraph() -> None:
    many = UncheckedResources(resources_by_type={f"aws_thing_{index}": 1 for index in range(8)})

    terminal = render_terminal([], Severity.HIGH, False, color=False, width=80, unchecked=many)

    summary = " ".join(terminal[terminal.index("Note:") :].split())
    assert all(len(line) <= 80 for line in terminal.splitlines())
    assert "8 resource(s) (8 type(s)) not checked" in summary
    assert "and 3 more" in summary
    assert TRIAL_URL in summary


_LOCATED = UncheckedResources(
    resources_by_type={"aws_totally_unlisted_thing": 3, "aws_other_unlisted_thing": 1},
    first_location=("modules/app/main.tf", 7),
)


def test_the_engine_records_the_first_unchecked_location(kb: KnowledgeBase) -> None:
    head = b'resource "aws_s3_bucket" "c" {}\n\nresource "aws_totally_unlisted_thing" "a" {}\n'

    result = run([ChangedFile(path="main.tf", head_content=head)], kb, default_rules())

    assert result.first_unchecked_location == ("main.tf", 3)


def test_sarif_carries_a_note_notification_and_no_extra_result() -> None:
    document = json.loads(render_sarif([_finding()], _LOCATED))

    [run_entry] = document["runs"]
    assert len(run_entry["results"]) == 1
    [invocation] = run_entry["invocations"]
    assert invocation["executionSuccessful"] is True
    [notification] = invocation["toolExecutionNotifications"]
    assert notification["level"] == "note"
    assert notification["descriptor"] == {"id": "unchecked_resources"}
    assert notification["message"]["text"].startswith("4 resource(s) (2 type(s)) not checked")
    assert notification["properties"]["resourcesByType"] == {
        "aws_totally_unlisted_thing": 3,
        "aws_other_unlisted_thing": 1,
    }
    location = notification["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "modules/app/main.tf"
    assert location["region"]["startLine"] == 7


def test_sarif_is_unchanged_when_every_resource_was_checked() -> None:
    assert render_sarif([_finding()], UncheckedResources()) == render_sarif([_finding()])
    assert "invocations" not in json.loads(render_sarif([_finding()]))["runs"][0]


def test_code_quality_adds_one_info_issue() -> None:
    issues = json.loads(render_code_quality([_finding()], _LOCATED))

    assert len(issues) == 2
    unchecked_issue = issues[-1]
    assert unchecked_issue["severity"] == "info"
    assert unchecked_issue["check_name"] == "unchecked_resources"
    assert unchecked_issue["location"] == {"path": "modules/app/main.tf", "lines": {"begin": 7}}
    assert "This is information, not a finding." in unchecked_issue["description"]


def test_the_code_quality_fingerprint_survives_a_changed_count_and_location() -> None:
    other = UncheckedResources(
        resources_by_type={"aws_rare_thing": 9}, first_location=("other.tf", 1)
    )

    first = json.loads(render_code_quality([], _LOCATED))[0]["fingerprint"]
    second = json.loads(render_code_quality([], other))[0]["fingerprint"]

    assert first == second


def test_code_quality_is_unchanged_when_every_resource_was_checked() -> None:
    assert render_code_quality([_finding()], UncheckedResources()) == render_code_quality(
        [_finding()]
    )
