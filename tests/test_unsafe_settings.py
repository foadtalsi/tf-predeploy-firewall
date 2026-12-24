"""Every entry of the unsafe settings table must accept the fix it suggests."""

from __future__ import annotations

import re

import pytest

from tfpdf.parser import parse_file
from tfpdf.report.finding import Category
from tfpdf.rules.base import FileInput
from tfpdf.rules.recommended_settings import RECOMMENDED_SETTINGS
from tfpdf.rules.unsafe_settings import UNSAFE_SETTINGS, UnsafeSetting, UnsafeSettingRule

SETTINGS = {
    **{rule_name: settings for rule_name, (_, settings) in UNSAFE_SETTINGS.items()},
    **RECOMMENDED_SETTINGS,
}
ENTRIES = [
    pytest.param(rule_name, setting, id=f"{setting.resource_types[0]}.{setting.path}")
    for rule_name, settings in SETTINGS.items()
    for setting in settings
    # Left out: a setting judged beside a pattern has no single text to write there.
    if all(re.fullmatch(r"[\w -]+", text) for text in setting.only_when.values())
]


def _with_the_fix(setting: UnsafeSetting) -> str:
    """A resource holding the suggested lines, inside the blocks the setting belongs to."""
    *blocks, _ = setting.path.split(".")
    if setting.fix.startswith(setting.unless_resource_sets):
        blocks = []  # The fix replaces the outdated block with another one.
    for position, block in enumerate(blocks):
        if setting.fix.startswith((f"{block} {{", f"{block} = {{")):
            blocks = blocks[:position]  # The fix brings this block and what it holds.
            break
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
    findings = UnsafeSettingRule(
        rule_name, Category.RECOMMENDED_SETTING, SETTINGS[rule_name]
    ).check(file_input, None)
    judged = [finding.message for finding in findings if finding.message.startswith(setting.path)]
    assert judged == []


LEFT_OFF = [
    pytest.param(rule_name, setting, id=f"{setting.resource_types[0]}.{setting.path}")
    for rule_name, settings in SETTINGS.items()
    for setting in settings
    if setting.absent is not None
    and not setting.optional_blocks
    and all(re.fullmatch(pattern, "") for pattern in setting.only_when_resource.values())
]


@pytest.mark.parametrize(("rule_name", "setting"), LEFT_OFF)
def test_a_setting_left_off_is_reported_once(rule_name: str, setting: UnsafeSetting) -> None:
    kind, _, source = setting.resource_types[0].partition(":")
    header = 'module "bare"' if source else f'resource "{kind}" "bare"'
    text = f"{header} {{\n{f'source = {chr(34)}{source}{chr(34)}' if source else ''}\n}}\n".encode()
    file_input = FileInput(
        path="main.tf", head_resources=parse_file("main.tf", text), head_source=text
    )
    rule = UnsafeSettingRule(rule_name, Category.RECOMMENDED_SETTING, [setting])
    assert len(rule.check(file_input, None)) == 1
