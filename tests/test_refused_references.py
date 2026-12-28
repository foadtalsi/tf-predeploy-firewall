"""References Terraform refuses, or that quietly name nothing, each beside the correct form.

What Terraform does with every case was checked by running `terraform validate` and `terraform plan`
1.14.3 on it. Each mistake was first found in the history of a public repository.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding, Severity
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.rules.entropy import looks_like_placeholder
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema

DECLARED = """
resource "terraform_data" "counted" {
  count = 1
}
resource "terraform_data" "looped" {
  for_each = toset(["k"])
}
resource "terraform_data" "single" {
}
module "counted" {
  source = "./m"
  count  = 1
}
module "looped" {
  source   = "./m"
  for_each = toset(["k"])
}
module "single" {
  source = "./m"
}
"""
MODULE = 'output "y" {\n  value = 1\n}\nresource "terraform_data" "inside" {\n}\n'


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _found(kb: KnowledgeBase, folder: Path, rule: str, source: str) -> list[Finding]:
    files = {"main.tf": source, "m/main.tf": MODULE}
    for path, content in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(content)
    changed = [ChangedFile(path=path, head_content=text.encode()) for path, text in files.items()]
    options = RunOptions(repo_dir=str(folder))
    findings = run(changed, kb, default_rules(), options).findings
    return [finding for finding in findings if finding.rule_name == rule]


@pytest.mark.parametrize(
    ("read", "refused"),
    [
        ("terraform_data.counted.id", True),
        ("terraform_data.looped.id", True),
        ("terraform_data.looped.k.id", True),
        ("terraform_data.single[0].id", True),
        ('terraform_data.single["k"].id', True),
        ("try(terraform_data.counted.id, 1)", True),
        ("can(terraform_data.single[0].id)", True),
        ('"${terraform_data.counted.id}"', True),
        ("jsonencode({ a = terraform_data.counted.id })", True),
        ("module.counted.y", True),
        ("module.looped.y", True),
        ("module.single[0].y", True),
        ("terraform_data.counted[0].id", False),
        ("terraform_data.counted[*].id", False),
        ("terraform_data.counted.*.id", False),
        ("terraform_data.counted.0.id", False),
        ("terraform_data.counted", False),
        ("terraform_data.looped", False),
        ('terraform_data.looped["k"].id', False),
        ("terraform_data.single.id", False),
        ("terraform_data.single[*].id", False),
        ("[for item in terraform_data.counted : item.id]", False),
        ("module.looped.k.y", False),
        ("module.counted.0.y", False),
        ("module.counted[*].y", False),
        ("module.single.y", False),
        ('module.single["y"]', False),
        ('terraform_data.single["${local.key}"]', False),
        ("try(module.counted.y, 1)", False),
    ],
)
def test_an_instance_is_read_with_its_key(
    kb: KnowledgeBase, tmp_path: Path, read: str, refused: bool
) -> None:
    source = f'{DECLARED}output "o" {{\n  value = {read}\n}}\n'
    assert bool(_found(kb, tmp_path, "instance_key_mismatch", source)) is refused


OBJECTS = """
locals {
  settings = { region = "eu-west-3", network = { cidr = "10.0.0.0/16" } }
  servers  = { small = { size = 1 }, large = { size = 2, disk = 3 } }
  computed = { for name in ["a"] : name => 1 }
}
"""
LOOP = 'resource "terraform_data" "loop" {\n  for_each = %s\n  input    = %s\n}\n'


@pytest.mark.parametrize(
    ("source", "refused"),
    [
        ('output "o" {\n  value = local.settings.regoin\n}\n', True),
        ('output "o" {\n  value = local.settings.network.cidrs\n}\n', True),
        ('output "o" {\n  value = local.settings.network.cidr\n}\n', False),
        ('output "o" {\n  value = try(local.settings.regoin, "")\n}\n', False),
        ('output "o" {\n  value = local.computed.b\n}\n', False),
        (LOOP % ("local.servers", "each.value.disk"), True),
        (LOOP % ("local.servers", "each.value.size"), False),
        (LOOP % ("local.servers", "try(each.value.disk, 0)"), False),
        (LOOP % ("local.servers", 'lookup(each.value, "disk", 0)'), False),
        (LOOP % ("local.servers", 'each.key == "large" ? each.value.disk : 0'), False),
        (LOOP % ("merge(local.servers, {})", "each.value.disk"), False),
    ],
)
def test_a_key_the_object_does_not_have(
    kb: KnowledgeBase, tmp_path: Path, source: str, refused: bool
) -> None:
    found = _found(kb, tmp_path, "unknown_object_key", OBJECTS + source)
    assert bool(found) is refused


MOVED = "moved {\n  from = terraform_data.old\n  to   = %s\n}\n"


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        (MOVED % "terraform_data.sngle", True),
        (MOVED % "module.sngle.terraform_data.inside", True),
        (MOVED % "module.single.terraform_data.insde", True),
        (MOVED % "terraform_data.single", False),
        (MOVED % "terraform_data.counted[0]", False),
        (MOVED % "module.single.terraform_data.inside", False),
        (MOVED % "module.looped", False),
        ("import {\n  to = module.single.terraform_data.insde\n  id = 1\n}\n", True),
        ("import {\n  to = terraform_data.single\n  id = 1\n}\n", False),
        # Moved twice over the life of the configuration.
        (
            MOVED % "terraform_data.between"
            + "moved {\n  from = terraform_data.between\n  to   = terraform_data.single\n}\n",
            False,
        ),
        (
            MOVED
            % "terraform_data.between"
            + "removed {\n  from = terraform_data.between\n  lifecycle {\n"
            "    destroy = false\n  }\n}\n",
            False,
        ),
    ],
)
def test_a_resource_is_moved_to_one_that_exists(
    kb: KnowledgeBase, tmp_path: Path, source: str, reported: bool
) -> None:
    assert bool(_found(kb, tmp_path, "moved_to_nothing", DECLARED + source)) is reported


@pytest.mark.parametrize(
    ("value", "reported"),
    [
        ('"terraform_data.single.id"', True),
        ('["a", "module.single.y"]', True),
        ('{ region = "var.region" }', True),
        ('"terraform_data.single"', False),  # A name, as in a sentence.
        ('"${terraform_data.single.id}"', False),
        ('"terraform_data.other.id"', False),
        ('"var.other"', False),
        ('{ "var.region" = 1 }', False),
        ('"see var.region"', False),
    ],
)
def test_a_reference_between_quotes(
    kb: KnowledgeBase, tmp_path: Path, value: str, reported: bool
) -> None:
    source = (
        f'{DECLARED}variable "region" {{\n  default = "var.region"\n}}\n'
        f'resource "terraform_data" "reader" {{\n  input = {value}\n}}\n'
    )
    found = [
        finding
        for finding in _found(kb, tmp_path, "reference_in_quotes", source)
        if finding.resource == "terraform_data.reader"
    ]
    assert bool(found) is reported


@pytest.mark.parametrize(
    ("rule", "reported", "source"),
    [
        ("lifecycle_not_literal", True, "prevent_destroy = var.protected"),
        ("lifecycle_not_literal", True, "create_before_destroy = !local.protected"),
        ("lifecycle_not_literal", False, "prevent_destroy = true"),
        ("lifecycle_not_literal", False, "prevent_destroy = !true"),
        ("lifecycle_not_literal", False, 'prevent_destroy = "true"'),
        ("lifecycle_not_literal", True, 'prevent_destroy = "yes"'),
        ("lifecycle_not_literal", True, "prevent_destroy = 1"),
        ("lifecycle_not_literal", True, "prevent_destroy = null"),
        ("terraform_block_refused", True, "ignore_changes = input"),
        ("terraform_block_refused", True, 'ignore_changes = "all"'),
        ("terraform_block_refused", True, 'ignore_changes = ["*"]'),
        ("terraform_block_refused", False, "ignore_changes = all"),
        ("terraform_block_refused", False, "ignore_changes = [input]"),
        ("terraform_block_refused", False, 'ignore_changes = ["input"]'),
        ("terraform_block_refused", True, "replace_triggered_by = terraform_data.b"),
        ("terraform_block_refused", True, 'replace_triggered_by = ["terraform_data.b"]'),
        ("terraform_block_refused", False, "replace_triggered_by = [terraform_data.b]"),
    ],
)
def test_a_lifecycle_setting_is_written_out(
    kb: KnowledgeBase, tmp_path: Path, rule: str, reported: bool, source: str
) -> None:
    resource = f'resource "terraform_data" "a" {{\n  lifecycle {{\n    {source}\n  }}\n}}\n'
    declared = 'variable "protected" {\n}\nlocals {\n  protected = true\n}\n'
    assert bool(_found(kb, tmp_path, rule, declared + resource)) is reported


@pytest.mark.parametrize(
    ("rule", "reported", "source"),
    [
        ("incomplete_block", True, 'output "a" {\n  sensitive = true\n}\n'),
        ("incomplete_block", True, 'module "a" {\n  name = "x"\n}\n'),
        ("incomplete_block", False, 'output "a" {\n  value = null\n}\n'),
        ("duplicate_declaration", True, 'provider "aws" {\n}\nprovider "aws" {\n}\n'),
        (
            "duplicate_declaration",
            True,
            'provider "aws" {\n  alias = "a"\n}\nprovider "aws" {\n  alias = "a"\n}\n',
        ),
        (
            "duplicate_declaration",
            False,
            'provider "aws" {\n}\nprovider "aws" {\n  alias = "a"\n}\n'
            'provider "aws" {\n  alias = "b"\n}\nprovider "google" {\n}\n',
        ),
    ],
)
def test_blocks_terraform_refuses(
    kb: KnowledgeBase, tmp_path: Path, rule: str, reported: bool, source: str
) -> None:
    assert bool(_found(kb, tmp_path, rule, source)) is reported


@pytest.mark.parametrize(
    ("resources", "reported"),
    [
        ('["arn:aws:s3:::a", var.name != "" ? "arn:aws:s3:::${var.name}" : ""]', True),
        ('["arn:aws:s3:::a", ""]', True),
        ('compact(["arn:aws:s3:::a", var.name != "" ? "arn:aws:s3:::b" : ""])', False),
        ('["arn:aws:s3:::a", var.name != "" ? "arn:aws:s3:::b" : "arn:aws:s3:::c"]', False),
        ('["arn:aws:s3:::a", var.name]', False),
    ],
)
def test_an_empty_text_in_a_policy(
    kb: KnowledgeBase, tmp_path: Path, resources: str, reported: bool
) -> None:
    source = (
        'variable "name" {\n  type = string\n}\n'
        'data "aws_iam_policy_document" "a" {\n  statement {\n'
        f'    actions   = ["s3:ListBucket"]\n    resources = {resources}\n  }}\n}}\n'
    )
    assert bool(_found(kb, tmp_path, "empty_value_in_policy", source)) is reported


@pytest.mark.parametrize(
    ("inline", "reported"), [("ingress = []", True), ("egress = []", False), ("", False)]
)
def test_an_empty_list_of_inline_rules_removes_the_standalone_ones(
    kb: KnowledgeBase, tmp_path: Path, inline: str, reported: bool
) -> None:
    source = (
        f'resource "aws_security_group" "a" {{\n  vpc_id = "vpc-1"\n  {inline}\n}}\n'
        'resource "aws_security_group_rule" "a" {\n  type = "ingress"\n  from_port = 443\n'
        '  to_port = 443\n  protocol = "tcp"\n  cidr_blocks = ["10.0.0.0/16"]\n'
        "  security_group_id = aws_security_group.a.id\n}\n"
    )
    found = _found(kb, tmp_path, "security_group_inline_and_standalone_rules", source)
    assert bool(found) is reported


#: One argument AWS or Google refuses, beside one it accepts.
REFUSED_VALUES = [
    ("aws_ssm_maintenance_window_task", "cutoff_behavior", '"1"', '"CANCEL_TASK"'),
    (
        "google_project_iam_custom_role",
        "permissions",
        '["resourcemanager.projects.get", "resourcemanager.projects.list"]',
        '["resourcemanager.projects.get"]',
    ),
    (
        "google_bigquery_dataset_iam_member",
        "dataset_id",
        '"${google_project.main.project_id}.events"',
        '"events_${google_project.main.number}"',
    ),
    (
        "aws_cloudwatch_metric_alarm",
        "comparison_operator",
        '"LessOrEqualToThanThreshold"',
        '"LessThanOrEqualToThreshold"',
    ),
    ("aws_cloudwatch_event_rule", "schedule_expression", '"rate(1 days)"', '"rate(1 day)"'),
    (
        "aws_iam_policy",
        "policy",
        "jsonencode({ Version = timestamp() })",
        'jsonencode({ Version = "2012-10-17" })',
    ),
    (
        "aws_security_group",
        "description",
        '"Access to the application\'s database"',
        '"Access to the application (database)"',
    ),
    ("aws_db_subnet_group", "subnet_ids", "[var.subnets[0]]", "[var.subnets[0], var.subnets[1]]"),
    (
        "azurerm_role_assignment",
        "role_definition_id",
        "azurerm_role_definition.reader.role_definition_id",
        "azurerm_role_definition.reader.role_definition_resource_id",
    ),
    ("google_bigquery_dataset_iam_member", "dataset_id", '"data.events"', "local.names.events"),
]


@pytest.mark.parametrize(("resource_type", "argument", "refused", "accepted"), REFUSED_VALUES)
def test_a_value_the_cloud_refuses(
    kb: KnowledgeBase,
    tmp_path: Path,
    resource_type: str,
    argument: str,
    refused: str,
    accepted: str,
) -> None:
    resource = f'resource "{resource_type}" "a" {{\n  {argument} = %s\n}}\n'
    assert _found(kb, tmp_path, "value_refused_by_cloud", resource % refused)
    assert not _found(kb, tmp_path, "value_refused_by_cloud", resource % accepted)


@pytest.mark.parametrize(
    ("resource_type", "argument", "name", "refused"),
    [
        ("aws_ssoadmin_permission_set", "name", "a" * 33, True),
        ("aws_ssoadmin_permission_set", "name", "a" * 32, False),
        ("azurerm_network_security_rule", "name", "a" * 81, True),
        ("azurerm_network_security_rule", "name", "a" * 80, False),
        ("google_bigquery_dataset", "dataset_id", "my-events", True),
        ("google_bigquery_dataset", "dataset_id", "my_events", False),
    ],
)
def test_a_name_the_cloud_refuses(
    kb: KnowledgeBase, tmp_path: Path, resource_type: str, argument: str, name: str, refused: bool
) -> None:
    source = f'resource "{resource_type}" "a" {{\n  {argument} = "{name}"\n}}\n'
    assert bool(_found(kb, tmp_path, "name_refused_by_cloud", source)) is refused


def test_an_object_action_on_a_bucket_named_by_a_local(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = (
        'resource "aws_s3_bucket" "data" {\n}\nlocals {\n  bucket = aws_s3_bucket.data.arn\n}\n'
        'data "aws_iam_policy_document" "a" {\n  statement {\n'
        '    actions   = ["s3:PutObject"]\n    resources = [%s]\n  }\n}\n'
    )
    rule = "s3_object_action_on_bucket_arn"
    assert _found(kb, tmp_path, rule, source % "local.bucket")
    assert not _found(kb, tmp_path, rule, source % '"${local.bucket}/*"')


@pytest.mark.parametrize(
    ("argument", "reported"),
    [
        ('resources = ["pods", "pods/logs"]', True),
        ('rules = [{ resources = ["pods/logs"], verbs = ["get"] }]', True),
        ('records = ["v=SPF1; include:example.com -all"]', True),
        ('resources = ["pods/log"]', False),
        ('records = ["v=spf1 include:example.com -all"]', False),
        ('records = ["v=spf1"]', False),
        ('schedule = "rate(30 day)"', True),
        ('schedule = "rate(30 days)"', False),
        ('schedule = "rate(1 day)"', False),
        # AWS gives this one as an example for EventBridge Scheduler.
        ('schedule = "rate(1 days)"', False),
        ('arn = "arn:aws:ssm:eu-west-3:${var.account}:log-group:*:*"', True),
        ('arn = "arn:aws:logs:eu-west-3:${var.account}:log-group:*:*"', False),
        ('records = ["10 feedback-smtp.${var.region}.amazonaws.com"]', True),
        ('records = ["10 feedback-smtp.${var.region}.amazonses.com"]', False),
        ('start = "2024-11-06T08:00:00:00Z"', True),
        ('start = "2024-11-06T08:00:00Z"', False),
        ('app = { environment = [{ name = "KEY", valueFrom = var.arn }] }', True),
        ('app = { environment = [{ name = "KEY", value = var.text }] }', False),
        ('app = { secrets = [{ name = "KEY", valueFrom = var.arn }] }', False),
    ],
)
def test_a_value_that_does_nothing(
    kb: KnowledgeBase, tmp_path: Path, argument: str, reported: bool
) -> None:
    source = f'module "a" {{\n  source = "./m"\n  {argument}\n}}\n'
    assert bool(_found(kb, tmp_path, "mistyped_value", source)) is reported


@pytest.mark.parametrize(
    ("resource", "reported"),
    [
        ("aws_s3_bucket.data.id", True),
        ('"${aws_s3_bucket.data.id}/*"', True),
        ("aws_s3_bucket.data[0].bucket", True),
        ("data.aws_s3_bucket.data.id", True),
        ('"my-queue"', True),
        ("aws_s3_bucket.data.arn", False),
        ('"${aws_s3_bucket.data.arn}/*"', False),
        ('"arn:aws:s3:::${aws_s3_bucket.data.id}/*"', False),
        ("aws_sns_topic.news.id", False),
        ("var.bucket", False),
        ('"*"', False),
        ('"___ARN___/*"', False),
    ],
)
@pytest.mark.parametrize(
    "policy",
    [
        'data "aws_iam_policy_document" "a" {\n  statement {\n    resources = [%s]\n  }\n}\n',
        'resource "aws_iam_policy" "a" {\n  policy = jsonencode({\n'
        "    Statement = [{ Resource = [%s] }]\n  })\n}\n",
        'resource "aws_iam_policy" "a" {\n  policy = jsonencode({\n'
        '    "Statement" = [{ "Resource" = %s }]\n  })\n}\n',
    ],
)
def test_a_policy_names_its_resources_by_arn(
    kb: KnowledgeBase, tmp_path: Path, policy: str, resource: str, reported: bool
) -> None:
    found = _found(kb, tmp_path, "policy_resource_not_arn", policy % resource)
    assert bool(found) is reported


@pytest.mark.parametrize(
    ("document", "reported"),
    [
        ('effect = "Allow"\n  statement {}', True),
        ("statement {\n    principals {}\n  }", True),
        ('statement {\n    condition {\n      test = "Bool"\n    }\n  }', True),
        (
            'statement {\n    principals {\n      type = "AWS"\n'
            '      identifiers = formatlist("arn:aws:iam::%s:*", var.accounts)\n    }\n  }',
            True,
        ),
        (
            'statement {\n    principals {\n      type = "AWS"\n'
            '      identifiers = formatlist("arn:aws:iam::%s:root", var.accounts)\n    }\n  }',
            False,
        ),
        ('policy_id = "a"\n  statement {\n    effect = "Allow"\n  }', False),
    ],
)
def test_the_shape_of_a_policy_document(
    kb: KnowledgeBase, tmp_path: Path, document: str, reported: bool
) -> None:
    source = f'data "aws_iam_policy_document" "a" {{\n  {document}\n}}\n'
    assert bool(_found(kb, tmp_path, "policy_document_malformed", source)) is reported


@pytest.mark.parametrize(
    ("value", "reported"),
    [
        ("login-errors", True),
        ("enabled", True),
        ('"login-errors"', False),
        ("[for name in [1] : name]", False),
        ('"%{for name in [1]}${name}%{endfor}"', False),
        ("null", False),
    ],
)
def test_a_text_written_without_quotes(
    kb: KnowledgeBase, tmp_path: Path, value: str, reported: bool
) -> None:
    source = f'resource "terraform_data" "a" {{\n  input = {value}\n}}\n'
    assert bool(_found(kb, tmp_path, "text_without_quotes", source)) is reported


def test_a_word_of_terraform_needs_no_quotes(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = (
        'resource "terraform_data" "a" {\n  lifecycle {\n    ignore_changes = all\n  }\n'
        '  provisioner "local-exec" {\n    when       = destroy\n    on_failure = continue\n'
        '    command    = "true"\n  }\n}\n'
        'variable "a" {\n  type = string\n}\n'
    )
    assert not _found(kb, tmp_path, "text_without_quotes", source)


@pytest.mark.parametrize(
    ("argument", "reported"),
    [
        ("role = aws_iam_role.a", True),
        ("role = var.create ? aws_iam_role.a : null", True),
        ("resources = [aws_iam_role.a]", True),
        ("role = aws_iam_role.a.name", False),
        ("role = one(aws_iam_role.a[*].name)", False),
        ("depends_on = [aws_iam_role.a]", False),
        ("for_each = aws_iam_role.a", False),
        ("lifecycle {\n    replace_triggered_by = [aws_iam_role.a]\n  }", False),
    ],
)
def test_a_whole_resource_given_as_a_value(
    kb: KnowledgeBase, tmp_path: Path, argument: str, reported: bool
) -> None:
    source = (
        'variable "create" {}\nresource "aws_iam_role" "a" {}\n'
        f'resource "aws_iam_role_policy" "b" {{\n  {argument}\n}}\n'
    )
    assert bool(_found(kb, tmp_path, "whole_resource_as_value", source)) is reported


@pytest.mark.parametrize(
    ("function", "statement", "extra", "reported"),
    [
        ("aws_lambda_function.a.arn", "logs", "", True),
        ("aws_lambda_function.a.arn", "events", "", False),
        ("aws_lambda_function.b.arn", "logs", "", False),
        ("aws_lambda_function.a.arn", "logs", "qualifier = 2", False),
        ("aws_lambda_function.a.arn", "logs", "count = 0", False),
    ],
)
def test_two_permissions_with_the_same_statement(
    kb: KnowledgeBase, tmp_path: Path, function: str, statement: str, extra: str, reported: bool
) -> None:
    source = (
        'resource "aws_lambda_permission" "first" {\n'
        '  function_name = aws_lambda_function.a.arn\n  statement_id = "logs"\n}\n'
        'resource "aws_lambda_permission" "second" {\n'
        f'  function_name = {function}\n  statement_id = "{statement}"\n  {extra}\n}}\n'
    )
    assert bool(_found(kb, tmp_path, "same_setting_twice", source)) is reported


@pytest.mark.parametrize(
    ("read", "reported"),
    [
        ("module.a[0].id", True),
        ("var.create ? module.a[0].id : null", False),
        ("try(module.a[0].id, null)", False),
    ],
)
def test_the_first_instance_of_a_module(
    kb: KnowledgeBase, tmp_path: Path, read: str, reported: bool
) -> None:
    source = (
        'variable "create" {}\n'
        'module "a" {\n  source = "./m"\n  count  = var.create ? 1 : 0\n}\n'
        f'output "id" {{\n  value = {read}\n}}\n'
    )
    found = _found(kb, tmp_path, "unsafe_zero_index_on_conditional", source)
    assert [finding.severity for finding in found] == ([Severity.MEDIUM] if reported else [])


def test_a_condition_is_the_same_with_a_dot_or_with_brackets(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    source = (
        'variable "bucket" {}\n'
        'resource "terraform_data" "a" {\n  count = var.bucket["create"] ? 1 : 0\n}\n'
        'output "id" {\n  value = var.bucket.create ? terraform_data.a[0].id : null\n}\n'
    )
    assert not _found(kb, tmp_path, "unsafe_zero_index_on_conditional", source)


@pytest.mark.parametrize(
    ("block", "refused", "accepted"),
    [
        (
            'resource "aws_cognito_user_pool" "a" {\n  lambda_config {\n'
            "    custom_email_sender {\n      lambda_version = %s\n    }\n  }\n}\n",
            "aws_lambda_function.sender.version",
            '"V1_0"',
        ),
        (
            'resource "azurerm_key_vault_certificate" "a" {\n  certificate_policy {\n'
            "    x509_certificate_properties {\n      subject = %s\n    }\n  }\n}\n",
            '"example.com"',
            '"CN=example.com"',
        ),
        (
            'resource "aws_wafv2_web_acl" "a" {\n  rule {\n    %s\n    statement {\n'
            "      managed_rule_group_statement {\n      }\n    }\n  }\n}\n",
            "priority = 1",
            "override_action {\n      none {}\n    }",
        ),
    ],
)
def test_a_nested_value_the_cloud_refuses(
    kb: KnowledgeBase, tmp_path: Path, block: str, refused: str, accepted: str
) -> None:
    assert _found(kb, tmp_path, "value_refused_by_cloud", block % refused)
    assert not _found(kb, tmp_path, "value_refused_by_cloud", block % accepted)


@pytest.mark.parametrize(("address", "refused"), [("192.0.2.1", True), ("192.0.2.1/32", False)])
def test_an_address_of_a_firewall_has_its_size(
    kb: KnowledgeBase, tmp_path: Path, address: str, refused: bool
) -> None:
    source = f'resource "aws_wafv2_ip_set" "a" {{\n  addresses = ["{address}"]\n}}\n'
    assert bool(_found(kb, tmp_path, "invalid_network_value", source)) is refused


@pytest.mark.parametrize(
    ("alias_of_topic", "alias_of_subscription", "refused"),
    [
        ("aws.us-west-2", None, True),
        ("aws.us-west-2", "aws.us_east_1", True),
        ("aws.us-west-2", "aws.us_west_2", False),
        ("aws.us-west-2", "aws.audit", False),
        ("aws.audit", None, False),
        (None, None, False),
    ],
)
def test_a_topic_in_another_region(
    kb: KnowledgeBase,
    tmp_path: Path,
    alias_of_topic: str | None,
    alias_of_subscription: str | None,
    refused: bool,
) -> None:
    def provider(alias: str | None) -> str:
        return f"  provider = {alias}\n" if alias else ""

    source = (
        f'resource "aws_sns_topic" "a" {{\n{provider(alias_of_topic)}}}\n'
        f'resource "aws_sns_topic_subscription" "b" {{\n{provider(alias_of_subscription)}'
        "  topic_arn = aws_sns_topic.a.arn\n}\n"
    )
    assert bool(_found(kb, tmp_path, "value_refused_by_cloud", source)) is refused


@pytest.mark.parametrize(
    ("first", "second", "reported"),
    [
        ("", "", True),
        ("count = var.on ? 1 : 0", "count = var.on ? 1 : 0", True),
        ("count = var.on ? 1 : 0", "count = var.on ? 0 : 1", False),
        ("", "provider = aws.other", False),
        ("for_each = var.names", "for_each = var.names", True),
        ("for_each = var.names", "for_each = var.others", False),
    ],
)
def test_two_alarms_with_the_same_name(
    kb: KnowledgeBase, tmp_path: Path, first: str, second: str, reported: bool
) -> None:
    alarm = 'resource "aws_cloudwatch_metric_alarm" "%s" {\n  alarm_name = "errors"\n  %s\n}\n'
    source = alarm % ("first", first) + alarm % ("second", second)
    assert bool(_found(kb, tmp_path, "same_setting_twice", source)) is reported


@pytest.mark.parametrize(
    ("call", "reported"),
    [
        ('format("no value", "a")', True),
        ('format("%s-%s", "a")', True),
        ('format("%s-%s", "a", "b")', False),
        ('format("%03d%%", 5)', False),
        ('format("%.2f", 5)', False),
        ('format("%[1]s-%[1]s", "a")', False),
        ('format("%s-%s", ["a", "b"]...)', False),
        ('format("%s-${path.module}", "a")', False),
    ],
)
def test_format_is_given_its_values(
    kb: KnowledgeBase, tmp_path: Path, call: str, reported: bool
) -> None:
    source = f'output "a" {{\n  value = {call}\n}}\n'
    assert bool(_found(kb, tmp_path, "unknown_function_call", source)) is reported


@pytest.mark.parametrize(
    ("contents", "reported"),
    [
        ('file("variables.tf")', []),
        ('file("${get_terragrunt_dir()}/variables.tf")', []),
        ('<<EOF\nvariable "env" {\n}\nEOF', []),
        # Nothing is certain when the file cannot be found.
        ('file("elsewhere.tf")', []),
        ('<<EOF\nvariable "region" {\n}\nEOF', ["var.env"]),
    ],
)
def test_a_name_declared_in_a_file_terragrunt_writes(
    kb: KnowledgeBase, tmp_path: Path, contents: str, reported: list[str]
) -> None:
    (tmp_path / "live").mkdir()
    (tmp_path / "live/variables.tf").write_text('variable "env" {\n}\n')
    (tmp_path / "live/terragrunt.hcl").write_text(
        f'generate "variables" {{\n  path = "variables.tf"\n  contents = {contents}\n}}\n'
    )
    found = _found(kb, tmp_path, "undeclared_reference", 'output "a" {\n  value = var.env\n}\n')
    assert [finding.message.split(" ")[0] for finding in found] == reported


def test_a_reference_that_starts_with_resource(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = (
        'resource "terraform_data" "a" {\n}\n'
        'output "read" {\n  value = resource.terraform_data.a.id\n}\n'
        'output "missing" {\n  value = resource.terraform_data.b.id\n}\n'
    )
    found = _found(kb, tmp_path, "undeclared_reference", source)
    assert [finding.resource for finding in found] == ["output.missing"]


def test_a_name_declared_in_a_template_beside_the_file(kb: KnowledgeBase, tmp_path: Path) -> None:
    (tmp_path / "locals.tf.jinja").write_text('locals {\n  owner = "{{ owner }}"\n}\n')
    source = 'output "a" {\n  value = [local.owner, local.missing]\n}\n'
    found = _found(kb, tmp_path, "undeclared_reference", source)
    assert [finding.message.split(" ")[0] for finding in found] == ["local.missing"]


@pytest.mark.parametrize(
    ("block", "reported"),
    [
        ("setting {\n    value = each.value.size\n  }", True),
        # The list can be empty, and what it repeats is then never read.
        (
            'dynamic "setting" {\n    for_each = can(each.value.size) ? [1] : []\n'
            "    content {\n      value = each.value.size\n    }\n  }",
            False,
        ),
    ],
)
def test_a_missing_key_in_a_repeated_block(
    kb: KnowledgeBase, tmp_path: Path, block: str, reported: bool
) -> None:
    source = (
        'resource "terraform_data" "a" {\n  for_each = { first = { name = "a" } }\n'
        f"  {block}\n}}\n"
    )
    assert bool(_found(kb, tmp_path, "unknown_object_key", source)) is reported


def _reports(
    kb: KnowledgeBase, folder: Path, rule: str, refused: str, accepted: str, block: str = "%s"
) -> None:
    assert _found(kb, folder, rule, block % refused)
    assert not _found(kb, folder, rule, block % accepted)


def test_an_index_past_the_last_instance(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = (
        'variable "size" {\n  default = 1\n}\n'
        'resource "terraform_data" "a" {\n  count = var.size\n}\n'
        'output "b" {\n  value = terraform_data.a[%s].id\n}\n'
    )
    _reports(kb, tmp_path, "instance_key_mismatch", "var.size", "var.size - 1", source)


def test_a_quoted_dependency_must_exist(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = DECLARED + 'resource "terraform_data" "b" {\n  depends_on = ["%s"]\n}\n'
    _reports(
        kb,
        tmp_path,
        "reference_in_quotes",
        "terraform_data.missing",
        "terraform_data.single",
        source,
    )


def test_a_whole_module_beside_values_of_modules(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = 'module "a" {\n  source = "./m"\n}\nmodule "b" {\n  source = "./m"\n}\n'
    source += 'module "c" {\n  source = "./m"\n  roles  = [module.a.y, %s]\n}\n'
    _reports(kb, tmp_path, "whole_resource_as_value", "module.b", "module.b.y", source)
    assert not _found(
        kb, tmp_path, "whole_resource_as_value", source.replace("module.a.y, %s", "module.a")
    )


ALIASED = 'provider "aws" {\n  alias = "logs"\n}\n'
QUEUE = 'resource "aws_sqs_queue" "a" {\n  provider = %s\n}\n'


@pytest.mark.parametrize(
    ("source", "reported"),
    [
        (ALIASED + QUEUE % "aws.other", True),
        (ALIASED + QUEUE % "aws.logs", False),
        (ALIASED + QUEUE % "each.value", False),
        # A folder that configures no provider "aws" receives them from its caller.
        (QUEUE % "aws.other", False),
        (
            ALIASED + "terraform {\n  required_providers {\n    aws = {\n"
            "      configuration_aliases = [aws.other]\n    }\n  }\n}\n" + QUEUE % "aws.other",
            False,
        ),
    ],
)
def test_a_provider_with_an_unknown_alias(
    kb: KnowledgeBase, tmp_path: Path, source: str, reported: bool
) -> None:
    assert bool(_found(kb, tmp_path, "undeclared_provider", source)) is reported


def test_a_shared_module_receives_its_providers(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = (ALIASED + QUEUE % "aws.other").encode()
    (tmp_path / "modules/a").mkdir(parents=True)
    (tmp_path / "modules/a/main.tf").write_bytes(source)
    changed = [ChangedFile(path="modules/a/main.tf", head_content=source)]
    findings = run(changed, kb, default_rules(), RunOptions(repo_dir=str(tmp_path))).findings
    assert not [finding for finding in findings if finding.rule_name == "undeclared_provider"]


@pytest.mark.parametrize(
    ("refused", "accepted"),
    [
        ("for_each = var.on ? [1] : [0]", "for_each = var.on ? [1] : []"),
        ("db_hostname = var.env == local.hostname", 'db_hostname = var.env == "p" ? "a" : "b"'),
        ("db_hostname = var.env == local.hostname", "is_production = var.env == local.name"),
        (
            "input = data.terraform_remote_state.a.vpc_id",
            "input = data.terraform_remote_state.a.outputs.vpc_id",
        ),
    ],
)
def test_a_value_with_another_meaning(
    kb: KnowledgeBase, tmp_path: Path, refused: str, accepted: str
) -> None:
    block = 'resource "terraform_data" "a" {\n  %s\n}\n'
    _reports(kb, tmp_path, "mistyped_value", refused, accepted, block)


ATTACHED = 'resource "aws_iam_role_policy_attachment" "a" {\n  policy_arn = "%s"\n}\n'
ALARM = 'resource "aws_cloudwatch_metric_alarm" "a" {\n  dimensions = {\n    %s\n  }\n}\n'
DISTRIBUTION = 'resource "aws_cloudfront_distribution" "a" {\n  %s\n}\n'
PATTERNS = 'resource "aws_wafv2_regex_pattern_set" "a" {\n  description = "%s"\n}\n'
SCOPES = (
    'resource "aws_wafv2_ip_set" "a" {\n  scope = "%s"\n}\n'
    'resource "aws_wafv2_web_acl" "a" {\n  scope = "CLOUDFRONT"\n'
    "  rule {\n    arn = aws_wafv2_ip_set.a.arn\n  }\n}\n"
)


@pytest.mark.parametrize(
    ("block", "refused", "accepted"),
    [
        (
            ATTACHED,
            "arn:aws:iam::${var.account}:policy/IAMFullAccess",
            "arn:aws:iam::aws:policy/IAMFullAccess",
        ),
        (
            ATTACHED,
            "arn:aws:iam::aws:policy/service-role/AmazonAthenaFullAccess",
            "arn:aws:iam::aws:policy/AmazonAthenaFullAccess",
        ),
        (
            ATTACHED,
            "arn:aws:iam::aws:policy/AmazonECSTaskExecutionRolePolicy",
            "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy",
        ),
        (ALARM, "LoadBalancer = aws_lb.a.id", "LoadBalancer = aws_lb.a.arn_suffix"),
        (ALARM, "TargetGroup = aws_lb_target_group.a.arn", "ServiceName = aws_ecs_service.a.name"),
        (
            DISTRIBUTION,
            "web_acl_id = aws_wafv2_web_acl.a.id",
            "web_acl_id = aws_wafv2_web_acl.a.arn",
        ),
        (DISTRIBUTION, "web_acl_id = aws_wafv2_web_acl.a.id", "web_acl_id = aws_waf_web_acl.a.id"),
        (
            DISTRIBUTION,
            "logging_config {\n    bucket = aws_s3_bucket.a.id\n  }",
            "logging_config {\n    bucket = aws_s3_bucket.a.bucket_domain_name\n  }",
        ),
        (PATTERNS, "The API's valid paths", "The valid paths of the API"),
        (SCOPES, "REGIONAL", "CLOUDFRONT"),
    ],
)
def test_a_setting_aws_does_not_accept(
    kb: KnowledgeBase, tmp_path: Path, block: str, refused: str, accepted: str
) -> None:
    _reports(kb, tmp_path, "value_refused_by_cloud", refused, accepted, block)


def test_two_resources_that_ask_for_one_name(kb: KnowledgeBase, tmp_path: Path) -> None:
    rule = 'resource "google_compute_global_forwarding_rule" "%s" {\n  for_each = %s\n'
    rule += '  name     = format("%%s-%%s", var.name, each.key)\n}\n'
    first = rule % ("http", "var.addresses")
    second = rule % ("https", "var.addresses")
    assert _found(kb, tmp_path, "same_setting_twice", first + second)
    assert not _found(
        kb, tmp_path, "same_setting_twice", first + second.replace("addresses", "others")
    )


# --- what must not block --------------------------------------------------


def test_modules_under_the_terraform_folder(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = 'module "a" {\n  source = "%s"\n}\n'
    for downloaded in ("./.terraform/modules/shared/network", "../.terraform/modules/shared"):
        assert not _found(kb, tmp_path, "missing_local_module_path", source % downloaded)
    assert _found(kb, tmp_path, "missing_local_module_path", source % "./missing")
    assert _found(kb, tmp_path, "missing_local_module_path", source % "/Users/someone/network")


def test_an_unused_provider_is_not_read(kb: KnowledgeBase, tmp_path: Path) -> None:
    provider = 'provider "aws" {\n  alias  = "logs"\n  region = local.missing\n}\n'
    assert not _found(kb, tmp_path, "undeclared_reference", provider)
    assert _found(kb, tmp_path, "undeclared_reference", provider + QUEUE % "aws.logs")
    default = provider.replace('  alias  = "logs"\n', "")
    assert not _found(kb, tmp_path, "undeclared_reference", default)
    used = default + 'data "aws_region" "here" {\n}\n'
    assert _found(kb, tmp_path, "undeclared_reference", used)


def test_a_provider_cannot_be_read(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = 'output "a" {\n  value = %s\n}\n'
    _reports(
        kb, tmp_path, "undeclared_reference", "provider.aws.default_tags", '"provider.aws"', source
    )


def test_depends_on_waits_for_a_whole_module(kb: KnowledgeBase, tmp_path: Path) -> None:
    called = 'module "a" {\n  source = "./m"\n}\nresource "terraform_data" "b" {\n  %s\n}\n'
    _reports(
        kb,
        tmp_path,
        "module_call_mismatch",
        "input = module.a.missing",
        "depends_on = [module.a.missing]",
        called,
    )


def test_files_kept_as_models(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = 'output "a" {\n  value = local.missing\n}\n'
    for folder, severity in (("pipeline-templates", Severity.MEDIUM), ("pipeline", Severity.HIGH)):
        path = f"{folder}/main.tf"
        (tmp_path / folder).mkdir()
        (tmp_path / path).write_text(source)
        changed = [ChangedFile(path=path, head_content=source.encode())]
        options = RunOptions(repo_dir=str(tmp_path))
        findings = run(changed, kb, default_rules(), options).findings
        found = [f.severity for f in findings if f.rule_name == "undeclared_reference"]
        assert found == [severity]


def test_a_value_managed_somewhere_else_is_no_secret() -> None:
    assert looks_like_placeholder("MANAGED_IN_CONSOLE")
    assert not looks_like_placeholder("Managed-2026-Pa55")


def test_an_archive_in_a_folder_called_as_a_module(kb: KnowledgeBase, tmp_path: Path) -> None:
    archive = 'data "archive_file" "a" {\n  source_file = "%s"\n}\n'
    root = {"main.tf": 'module "app" {\n  source = "./app"\n}\n'}
    for given, reported in (("./app.py", True), ("${path.module}/app.py", False)):
        files = {**root, "app/main.tf": archive % given}
        for path, content in files.items():
            (tmp_path / path).parent.mkdir(exist_ok=True)
            (tmp_path / path).write_text(content)
        changed = [ChangedFile(path=p, head_content=c.encode()) for p, c in files.items()]
        findings = run(changed, kb, default_rules(), RunOptions(repo_dir=str(tmp_path))).findings
        rule = "relative_file_path_without_path_module"
        assert any(finding.rule_name == rule for finding in findings) is reported
