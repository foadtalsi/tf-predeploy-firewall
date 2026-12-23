"""Every entry of the unsafe settings table must accept the fix it suggests."""

from __future__ import annotations

import re

import pytest

from tfpdf.parser import parse_file
from tfpdf.rules.base import FileInput
from tfpdf.rules.unsafe_settings import UNSAFE_SETTINGS, UnsafeSetting, UnsafeSettingRule

ENTRIES = [
    pytest.param(rule_name, setting, id=f"{setting.resource_types[0]}.{setting.path}")
    for rule_name, (_, settings) in UNSAFE_SETTINGS.items()
    for setting in settings
    # Left out: a setting judged beside a pattern has no single text to write there.
    if all(re.fullmatch(r"[\w -]+", text) for text in setting.only_when.values())
]


def _with_the_fix(setting: UnsafeSetting) -> str:
    """A resource holding the suggested lines, inside the blocks the setting belongs to."""
    *blocks, _ = setting.path.split(".")
    if blocks and setting.fix.startswith(blocks[-1]):
        blocks.pop()  # The fix brings its own block.
    beside = "".join(f'{name} = "{text}"\n' for name, text in setting.only_when.items())
    body = beside + setting.fix
    for block in reversed(blocks):
        body = f"{block} {{\n{body}\n}}"
    return f'resource "{setting.resource_types[0]}" "fixed" {{\n{body}\n}}\n'


@pytest.mark.parametrize(("rule_name", "setting"), ENTRIES)
def test_the_suggested_fix_satisfies_the_rule(rule_name: str, setting: UnsafeSetting) -> None:
    source = _with_the_fix(setting).encode()
    resources = parse_file("main.tf", source)
    file_input = FileInput(path="main.tf", head_resources=resources, head_source=source)
    findings = UnsafeSettingRule(rule_name).check(file_input, None)
    judged = [finding.message for finding in findings if finding.message.startswith(setting.path)]
    assert judged == []
