"""Terraform's JSON syntax is rewritten as HCL and read by every rule."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tfpdf import hcl, jsonconfig, schema
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import RunOptions, default_rules, run


def _rewritten(document: object) -> str:
    text = jsonconfig.translate(json.dumps(document).encode()).text
    _, diagnostics = hcl.parse_config(text, "main.tf")
    assert not diagnostics.has_errors(), text.decode()
    return text.decode()


def _scan(content: str, base: str | None = None) -> list[Finding]:
    file = ChangedFile(
        path="main.tf.json",
        head_content=content.encode(),
        base_content=None if base is None else base.encode(),
    )
    return run([file], schema.load(), default_rules(), RunOptions()).findings


def test_objects_become_blocks_or_maps_as_the_schema_says() -> None:
    text = _rewritten(
        {
            "resource": {
                "aws_instance": {
                    "a": {
                        "root_block_device": {"volume_size": 20},
                        "tags": {"cost center": "12"},
                        "depends_on": ["aws_vpc.main"],
                        "lifecycle": {"ignore_changes": ["tags"]},
                    }
                }
            }
        }
    )
    assert "root_block_device {" in text
    assert "tags = {" in text
    assert "aws_vpc.main," in text and '"aws_vpc.main"' not in text


def test_templates_stay_expressions_and_text_stays_text() -> None:
    text = _rewritten(
        {
            "locals": {
                "whole": '${lookup(var.names, "a")}',
                "part": 'x-${var.name}-"quoted"\nnext',
                "escaped": "$${not_a_reference}",
            },
            "variable": {"v": {"type": "list(string)", "default": "${literal}"}},
        }
    )
    assert 'whole = lookup(var.names, "a")' in text
    assert 'part = "x-${var.name}-\\"quoted\\"\\nnext"' in text
    assert 'escaped = "$${not_a_reference}"' in text
    assert "type = list(string)" in text
    assert 'default = "$${literal}"' in text


def test_a_finding_names_the_line_of_the_json_file() -> None:
    content = """{
  "resource": {
    "aws_db_instance": {
      "main": {
        "engine": "postgres",
        "instance_class": "db.t4g.medium",
        "publicly_accessible": true
      }
    }
  }
}
"""
    findings = {finding.rule_name: finding for finding in _scan(content)}
    assert findings["public_data_store"].line == 7
    assert all(finding.fix is None for finding in findings.values())


def test_a_replacement_is_seen_between_two_json_revisions() -> None:
    content = '{"resource": {"aws_db_instance": {"main": {"db_name": "%s"}}}}'
    rules = {finding.rule_name for finding in _scan(content % "new", content % "old")}
    assert "force_new_change" in rules


@pytest.mark.parametrize(
    ("content", "rule_name"),
    [
        ('{"resource": {', "unparsable_file"),
        ("not json", "unparsable_file"),
        ('{"resources": {}}', "unsupported_file_format"),
        ('{"resource": {"aws_vpc": "main"}}', "unsupported_file_format"),
        ('{"locals": {"a": "${1 /* }", "b": "*/ 1}"}}', "unsupported_file_format"),
        ('{"locals": {"a": "${var.a"}}', "unsupported_file_format"),
        ("[" * 5000, "too_complex_file"),
    ],
)
def test_what_cannot_be_read_is_reported(content: str, rule_name: str) -> None:
    findings = _scan(content)
    assert len(findings) == 1
    assert findings[0].rule_name in (rule_name, "unparsable_file" if "[" * 9 in content else "")


def test_a_json_file_completes_the_module_it_belongs_to(tmp_path: Path) -> None:
    (tmp_path / "variables.tf.json").write_text('{"variable": {"name": {"default": "a"}}}')
    main = b'resource "aws_sqs_queue" "a" {\n  name = var.name\n}\nresource "aws_sqs_queue" "b" {\n  name = var.other\n}\n'
    (tmp_path / "main.tf").write_bytes(main)
    result = run(
        [ChangedFile(path="main.tf", head_content=main)],
        schema.load(),
        default_rules(),
        RunOptions(repo_dir=str(tmp_path)),
    )
    undeclared = [f for f in result.findings if f.rule_name == "undeclared_reference"]
    assert [finding.resource for finding in undeclared] == ["aws_sqs_queue.b"]
