"""What the documentation says an argument needs or is only for, and how it is read."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.parser import Resource, parse_file
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.rules.documented_needs import documented_needs_missed, missed
from tfpdf.rules.documented_ranges import out_of_range
from tfpdf.schema import load as load_schema
from tfpdf.schema.signatures import DocumentedNeed, _documented_needs

_PATH = Path(__file__).parent.parent / "tools" / "update_documented_needs.py"
_SPEC = importlib.util.spec_from_file_location("update_documented_needs", _PATH)
assert _SPEC is not None
assert _SPEC.loader is not None
tool = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = tool
_SPEC.loader.exec_module(tool)

# --- how a sentence is read -----------------------------------------------


@pytest.mark.parametrize(
    ("description", "expected"),
    [
        ("(Optional) A size. Required when `type` is `CUSTOM`.", ("needed", "type", "CUSTOM")),
        ("(Optional, Required if `type` is set to `A` or `B`)", ("needed", "type", "A", "B")),
        ("(Optional) A size. Required if `parent` is specified.", ("needed", "parent")),
        ("(Optional) A size. Required for the `JWT` authorizer type.", ("needed", "authorizer_type", "JWT")),
        ("(Optional) Only valid for `type` of `gp3`.", ("only", "type", "gp3")),
        ("(Optional) Can only be set when `kms_encrypted` is true.", ("only", "kms_encrypted", "true")),
        ("(Optional) Cannot be set if `manage` is set to `true`.", ("refused", "manage", "true")),
        ("(Optional) A size. Conflicts with `count` and `length`.", ("apart", "count", "length")),
        ("(Optional) Cannot be used with `count`.", ("apart", "count")),
    ],
)  # fmt: skip
def test_a_sentence(description: str, expected: tuple[str, ...]) -> None:
    [condition] = tool.conditions_of(f"* `size` - {description}\n")
    assert condition.argument == "size"
    assert (condition.kind, *condition.others, *condition.values) == expected


def test_a_sentence_that_says_two_things() -> None:
    page = "* `key` - (Optional) Required when `mode` is `KMS`, must not be set otherwise.\n"
    assert {condition.kind for condition in tool.conditions_of(page)} == {"needed", "only"}


@pytest.mark.parametrize(
    "description",
    [
        "(Required) A size. Required when the region is a new one.",
        "(Optional) Required when `type` is `CUSTOM` and the account is a member.",
        "(Optional) Should not be specified when `type` is `CUSTOM`.",
        "(Optional) Required if `length` is not specified.",
    ],
)
def test_a_sentence_that_is_not_kept(description: str) -> None:
    assert tool.conditions_of(f"* `size` - {description}\n") == set()


def test_an_argument_described_twice_needs_the_condition_twice() -> None:
    page = "* `port` - (Optional) Required when `type` is `ip`.\n* `port` - (Optional) A port.\n"
    assert tool.conditions_of(page) == set()


def test_an_argument_of_several_blocks_does_not_depend_on_one_around() -> None:
    block = {
        "attributes": {"type": {}, "port": {}},
        "block_types": {"check": {"block": {"attributes": {"port": {}, "path": {}}}}},
    }
    assert tool.places_of(block, tool.Condition("needed", "port", ("type",), ("ip",))) == []
    assert tool.places_of(block, tool.Condition("needed", "path", ("type",), ("ip",))) == [
        ("check",)
    ]


def test_an_argument_the_provider_fills_in_is_never_missing() -> None:
    block = {"attributes": {"type": {}, "port": {"computed": True}}}
    assert tool.places_of(block, tool.Condition("needed", "port", ("type",), ("ip",))) == []
    assert tool.places_of(block, tool.Condition("only", "port", ("type",), ("ip",))) == [()]


# --- every condition kept -------------------------------------------------

_KEPT = [(type_, need) for type_, needs in _documented_needs().items() for need in needs]


def written(type_: str, need: DocumentedNeed, **arguments: str) -> Resource:
    lines = "\n".join(f'{name} = "{given}"' for name, given in arguments.items())
    for block in reversed(need.blocks):
        lines = f"{block} {{\n{lines}\n}}"
    [resource] = parse_file("main.tf", f'resource "{type_}" "a" {{\n{lines}\n}}\n'.encode())
    return resource


@pytest.mark.parametrize(
    ("type_", "need"), _KEPT, ids=lambda part: part if isinstance(part, str) else part.argument
)
def test_a_condition_met_and_missed(type_: str, need: DocumentedNeed) -> None:
    other = need.others[0]
    accepted = need.values[0] if need.values else "given"
    both = written(type_, need, **{need.argument: "given", other: accepted})
    if need.kind == "needed":
        met, not_met = both, written(type_, need, **{other: accepted})
    else:
        without = {need.argument: "given"} | ({other: "another"} if need.values else {})
        met, not_met = both, written(type_, need, **without)
        if need.kind != "only":
            met, not_met = not_met, met
    assert not list(missed(met, need))
    assert len(list(missed(not_met, need))) == 1


# --- what is not known ----------------------------------------------------


def problems(source: str) -> list[str]:
    [resource] = parse_file("main.tf", source.encode())
    return [explanation for _, explanation in documented_needs_missed(resource)]


def volume(body: str) -> str:
    return f'resource "aws_ebs_volume" "a" {{\n{body}\n}}\n'


def test_a_value_that_is_not_known_is_left_alone() -> None:
    assert problems(volume('type = "gp2"\nthroughput = 200')) == [
        'throughput is only for type = "gp3", and it is "gp2"'
    ]
    assert not problems(volume("type = var.type\nthroughput = 200"))
    assert not problems(volume('type = "gp2"\nthroughput = var.throughput'))


def test_null_false_and_zero_ask_for_nothing() -> None:
    assert not problems(volume('type = "gp2"\nthroughput = null'))
    assert not problems(volume('type = "gp2"\nthroughput = 0'))


def test_a_block_written_with_dynamic_is_there() -> None:
    trigger = 'resource "aws_lb_listener" "a" {\ndefault_action {\ntype = "redirect"\n%s}\n}\n'
    assert problems(trigger % "") == ['type = "redirect" needs redirect']
    block = 'dynamic "redirect" {\nfor_each = var.all\ncontent {}\n}\n'
    assert not problems(trigger % block)


def test_two_arguments_that_exclude_each_other_are_reported_once() -> None:
    actions = 'job_name = "a"\ncrawler_name = "b"'
    source = f'resource "aws_glue_trigger" "a" {{\nactions {{\n{actions}\n}}\n}}\n'
    assert len(problems(source)) == 1


WEBSITE = """
resource "aws_s3_bucket_website_configuration" "a" {
  dynamic "error_document" {
    for_each = %s
    content { key = "a" }
  }
  dynamic "redirect_all_requests_to" {
    for_each = %s
    content { host_name = "a" }
  }
}
"""
NODE_GROUP = """
resource "aws_eks_node_group" "a" {
  disk_size = 50
  dynamic "launch_template" {
    for_each = %s
    content { name = "a" }
  }
}
"""
TEMPLATE = """
resource "aws_launch_template" "a" {
  vpc_security_group_ids = ["sg-0a1b2c3d"]
  dynamic "network_interfaces" {
    for_each = %s
    content { device_index = 0 }
  }
}
"""


@pytest.mark.parametrize("source", [WEBSITE, NODE_GROUP, TEMPLATE])
def test_a_dynamic_block_that_may_give_nothing_excludes_nothing(
    source: str, tmp_path: Path
) -> None:
    def reported(for_each: str) -> list[str]:
        files = [ChangedFile(path="main.tf", head_content=source.replace("%s", for_each).encode())]
        (tmp_path / "main.tf").write_bytes(files[0].head_content or b"")
        options = RunOptions(repo_dir=str(tmp_path))
        found = run(files, load_schema(), default_rules(), options).findings
        return [problem.message for problem in found if problem.rule_name == "refused_at_apply"]

    assert len(reported("[1]")) == 1
    assert not reported("local.unknown")


# --- default values and ranges --------------------------------------------


def test_the_default_value_counts() -> None:
    share = 'resource "aws_storagegateway_nfs_file_share" "a" {\nkms_key_arn = "a"\n%s\n}\n'
    assert problems(share % "") == [
        'kms_key_arn is only for kms_encrypted = "true", and it is "false" by default'
    ]
    assert not problems(share % "kms_encrypted = var.encrypted")
    assert not problems(share % "kms_encrypted = true")
    assert problems(volume("throughput = 200")) == [
        'throughput is only for type = "gp3", and it is "gp2" by default'
    ]


def test_a_default_is_read() -> None:
    assert tool.defaults_of("* `mode` - (Optional) Defaults to `fast`.\n") == {"mode": "fast"}
    assert tool.defaults_of("* `mode` - (Optional) A mode. (Default: `fast`).\n") == {
        "mode": "fast"
    }
    depends = '* `mode` - (Optional) The default is "a" if `iops` is set, "b" if not.\n'
    assert tool.defaults_of(depends) == {"mode": ""}


@pytest.mark.parametrize(
    ("description", "expected"),
    [
        ("Must be between 1 and 1,000.", {"size": (1, 1000)}),
        ("Valid values are from `7` to `30` days.", {"size": (7, 30)}),
        ("Minimum value of 60. Maximum value of 3600.", {"size": (60, 3600)}),
        ("Between 1 and 128 characters.", {}),
        ("Between 0 and 900 when the target is S3.", {}),
        ("Between 0000 and 0777 (octal).", {}),
        ("Between 1 and 5. For a cluster, between 1 and 9.", {}),
    ],
)
def test_a_range(description: str, expected: dict[str, tuple[int, int]]) -> None:
    assert tool.ranges_of(f"* `size` - (Optional) A size. {description}\n") == expected


def test_a_number_out_of_its_range() -> None:
    def reported(days: str) -> list[str]:
        secret = (
            f'resource "aws_secretsmanager_secret" "a" {{\nrecovery_window_in_days = {days}\n}}'
        )
        [resource] = parse_file("main.tf", secret.encode())
        return [explanation for _, explanation in out_of_range(resource)]

    assert reported("3") == ["recovery_window_in_days = 3: it goes from 7 to 30"]
    assert not reported("7")
    assert not reported("30")
    # Deletes at once.
    assert not reported("0")
    assert not reported("var.days")
