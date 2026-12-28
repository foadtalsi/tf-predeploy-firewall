"""Calls that fail with the values the repository gives them.

Every verdict is the one `terraform plan` 1.14.3 gave to the same expression.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import load as load_schema

FAILS = [
    'cidrsubnet("10.0.0.0/24", 10, 1)',
    'cidrsubnet("10.0.0.0/16", 2, 5)',
    'cidrhost("10.0.0.0/30", 9)',
    'cidrsubnet("10.0.0.0/33", 1, 1)',
    'cidrhost("10.0.0.1", 1)',
    'timeadd("2024-01-01T00:00:00Z", "1d")',
    'timeadd("2024-01-01", "1h")',
    'formatdate("yyyy-MM-dd", "2024-01-01T00:00:00Z")',
    'formatdate("YYYY", "2024-01-01")',
    'regex("(", "abc")',
    'regex("(?!a)b", "abc")',
    'replace("abc", "/(/", "")',
    'jsondecode("{a:1}")',
    'base64decode("***")',
    'tonumber("abc")',
    'tobool("yes")',
    'lookup({a=1}, "b")',
    "one([1,2])",
    "slice([1,2], 0, 5)",
    'zipmap(["a","b"], [1])',
    "[1,2][2]",
    "[1,2][-1]",
    "{a=1}[0]",
]

WORKS = [
    'cidrsubnet("10.0.0.0/16", 8, 5)',
    'cidrsubnets("10.0.0.0/24", 8, 8)',
    'timeadd("2024-01-01T00:00:00Z", "24h")',
    'formatdate("YYYY-MM-DD", "2024-01-01T00:00:00Z")',
    'jsondecode("{\\"a\\":1}")',
    'lookup({a=1}, "b", 2)',
    'substr("abc", 5, 1)',
    'split("", "abc")',
    "log(0, 10)",
    "1/0",
    "5 % 0",
    "merge({a=1}, null)",
    'fileset(path.module, "*")',
    'matchkeys(["a"], ["b"], ["c","d"])',
    'bcrypt("a", 40)',
    'nonsensitive("a")',
    "sha256(5)",
    'strcontains("a", 5)',
    "ephemeralasnull(1)",
    "{ a = 1, a = 2 }",
    'join(",", [1, 2])',
]


def _found(folder: Path, rule: str, source: str) -> list[Finding]:
    (folder / "main.tf").write_text(source)
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]
    options = RunOptions(repo_dir=str(folder))
    findings = run(changed, load_schema(), default_rules(), options).findings
    return [finding for finding in findings if finding.rule_name == rule]


def _output(expression: str) -> str:
    return f'output "o" {{\n  value = {expression}\n}}\n'


@pytest.mark.parametrize("expression", FAILS)
def test_a_call_that_fails_is_reported(expression: str, tmp_path: Path) -> None:
    assert _found(tmp_path, "function_value_refused", _output(expression))


@pytest.mark.parametrize("expression", WORKS)
def test_a_call_that_works_is_not_reported(expression: str, tmp_path: Path) -> None:
    assert not _found(tmp_path, "function_value_refused", _output(expression))


def test_the_value_of_a_variable_is_followed(tmp_path: Path) -> None:
    source = 'variable "cidr" {\n  default = "10.0.0.0/24"\n}\n'
    source += _output("cidrsubnet(var.cidr, 10, 1)")
    assert _found(tmp_path, "function_value_refused", source)


@pytest.mark.parametrize(
    "expression", ['var.on ? cidrhost("10.0.0.0/30", 9) : ""', 'try({ a = 1 }["b"], 2)']
)
def test_what_is_not_computed_is_not_reported(expression: str, tmp_path: Path) -> None:
    source = 'variable "on" {\n  default = false\n}\n' + _output(expression)
    assert not _found(tmp_path, "function_value_refused", source)


def test_what_a_secret_is_worth_is_not_shown(tmp_path: Path) -> None:
    findings = _found(tmp_path, "function_value_refused", _output('base64decode("hunter2!")'))
    assert "hunter2" not in findings[0].message


@pytest.mark.parametrize(("default", "is_reported"), [("5", True), ("20", False), ("null", False)])
def test_a_default_is_given_to_its_own_validation(
    default: str, is_reported: bool, tmp_path: Path
) -> None:
    source = f"""\
variable "size" {{
  type    = number
  default = {default}
  validation {{
    condition     = var.size > 10
    error_message = "Too small."
  }}
}}
"""
    assert bool(_found(tmp_path, "default_refused_by_validation", source)) is is_reported


def test_a_file_that_is_not_there(tmp_path: Path) -> None:
    source = _output('file("${path.module}/polcy.json")')
    assert not _found(tmp_path, "missing_file", source)
    (tmp_path / "policy.json").write_text("{}")
    assert "did you mean policy.json?" in _found(tmp_path, "missing_file", source)[0].message
    assert not _found(tmp_path, "missing_file", source.replace("polcy", "policy"))
