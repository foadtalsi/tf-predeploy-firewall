"""A rule marked `reads_only_the_text` is not run again for each call of a module. It would miss
findings if it read what a call changes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tfpdf.hcl.diagnostics import HCLParseError
from tfpdf.parser import parse_file
from tfpdf.rules import default_rules
from tfpdf.rules.base import FileInput
from tfpdf.schema import load as load_schema

CASES = Path(__file__).resolve().parent.parent / "benchmarks" / "cases"
#: What differs from one call of a module to another.
CHANGED_BY_A_CALL = {"scope", "head_resources", "base_resources", "base_source", "base_sources"}
RULES = [rule for rule in default_rules() if getattr(rule, "reads_only_the_text", False)]


class _WithoutValues:
    """The input of a rule, refusing what a call changes."""

    def __init__(self, file_input: FileInput) -> None:
        self._file_input = file_input

    def __getattr__(self, name: str) -> Any:
        assert name not in CHANGED_BY_A_CALL, f"{name} was read"
        return getattr(self._file_input, name)


@pytest.fixture(scope="module")
def inputs() -> list[FileInput]:
    found = []
    for head in sorted(CASES.glob("*/head")):
        sources = {file.name: file.read_bytes() for file in sorted(head.glob("*.tf"))}
        for path, source in sources.items():
            try:
                resources = parse_file(path, source)
            except HCLParseError:
                continue  # A case is about a file that does not parse.
            found.append(
                FileInput(
                    path=path,
                    head_resources=resources,
                    head_source=source,
                    module_sources=sources,
                    repo_dir=str(head),
                    is_called_module=True,
                )
            )
    return found


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: type(rule).__name__)
def test_the_rule_reads_nothing_a_call_changes(rule: Any, inputs: list[FileInput]) -> None:
    knowledge_base = load_schema()
    for file_input in inputs:
        rule.check(_WithoutValues(file_input), knowledge_base)


def test_several_rules_are_marked() -> None:
    assert len(RULES) > 15
