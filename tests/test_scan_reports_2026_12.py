"""Cases from scans of public module repositories, December 2026.

Each one either blocked a merge on something that was not a problem, or let a file through
unread. The shapes are kept; the repositories are not named.
"""

from __future__ import annotations

import pytest

from tfpdf import hcl
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _scan(kb: KnowledgeBase, source: str) -> list[Finding]:
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]
    return run(changed, kb, default_rules()).findings


def _rule(findings: list[Finding], *names: str) -> list[Finding]:
    return [finding for finding in findings if finding.rule_name in names]


# --- valid HCL the parser refused --------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        # A newline between `in` and the collection, in an object for expression.
        "locals {\n  rules = { for k, v in\n    {\n      a = 1\n    } : k => v if true }\n}\n",
        # A conditional broken over lines after `=>`.
        'locals {\n  labels = { for k in local.names : k => local.case == "none" ? local.x[k] :\n'
        '    local.case == "upper" ? upper(local.x[k]) : lower(local.x[k])\n  }\n}\n',
        # Newlines around every part of an object for expression.
        "locals {\n  m = {\n    for k, v in var.m\n    :\n    k\n    =>\n    v\n"
        "    if v != null\n  }\n}\n",
    ],
)
def test_newlines_inside_an_object_for_expression_are_whitespace(source: str) -> None:
    _, diagnostics = hcl.parse_config(source.encode(), "main.tf")

    assert not diagnostics.has_errors(), [str(diagnostic) for diagnostic in diagnostics]


def test_newlines_still_separate_the_items_of_an_object() -> None:
    """Only a for expression ignores newlines; an object item still ends at its line."""
    source = b"locals {\n  m = { for k in var.l : k => {\n    a = 1\n    b = 2\n  } }\n}\n"
    file, diagnostics = hcl.parse_config(source, "main.tf")

    assert not diagnostics.has_errors()
    assert file is not None


# --- secrets judged by their value -------------------------------------------------------------


COGNITO_CLIENT = """resource "aws_cognito_user_pool_client" "app" {
  name         = "app"
  user_pool_id = "eu-west-3_abc"
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
}
"""


def test_a_unit_of_time_under_a_token_name_is_not_a_credential(kb: KnowledgeBase) -> None:
    assert _rule(_scan(kb, COGNITO_CLIENT), "hardcoded_credential") == []


@pytest.mark.parametrize(
    "value",
    [
        "arn:aws:secretsmanager:eu-west-3:123456789012:secret:db-AbCdEf",
        "projects/123/secrets/db-password/versions/latest",
        "https://main.vault.azure.net/secrets/db-password",
        "{{resolve:secretsmanager:db:SecretString:password}}",
    ],
)
def test_a_reference_to_a_secret_manager_is_not_a_credential(kb: KnowledgeBase, value: str) -> None:
    source = f'module "app" {{\n  source      = "./app"\n  db_password = "{value}"\n}}\n'

    assert _rule(_scan(kb, source), "hardcoded_credential") == []


@pytest.mark.parametrize("name", ["ssh_passphrase", "admin_pwd", "apikey"])
def test_more_credential_names_are_read(kb: KnowledgeBase, name: str) -> None:
    source = f'module "app" {{\n  source = "./app"\n  {name} = "c0rrect-h0rse-battery"\n}}\n'

    assert len(_rule(_scan(kb, source), "hardcoded_credential")) == 1


def test_a_written_out_weak_password_is_still_reported(kb: KnowledgeBase) -> None:
    """A real word is not a setting word: password = "password" is a credential, however poor."""
    source = 'resource "aws_db_instance" "db" {\n  password = "password"\n}\n'

    assert len(_rule(_scan(kb, source), "hardcoded_credential")) == 1


def test_a_fill_in_placeholder_is_not_reported(kb: KnowledgeBase) -> None:
    source = (
        'variable "aws_secret_access_key" {\n  default = "enter-your-secret-access-key"\n}\n'
        'provider "aws" {\n  secret_key = var.aws_secret_access_key\n}\n'
    )

    assert _rule(_scan(kb, source), "hardcoded_credential", "credential_value_entropy") == []


# --- statistics measured per value, not per list -----------------------------------------------


KMS_ACTIONS = """module "kms" {
  source = "./kms"
  key_administrator_actions = [
    "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
    "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource",
    "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
  ]
}
"""


def test_a_list_of_iam_actions_is_not_a_high_entropy_secret(kb: KnowledgeBase) -> None:
    assert _rule(_scan(kb, KMS_ACTIONS), "credential_value_entropy") == []


def test_a_random_value_inside_a_list_is_still_measured(kb: KnowledgeBase) -> None:
    source = (
        'module "app" {\n  source = "./app"\n'
        '  signing_keys = ["rotated-2026", "q8Zt3Lw0Pk7Yx2Vb9Nf4Hc6Rm1Sd5Ga"]\n}\n'
    )

    assert len(_rule(_scan(kb, source), "credential_value_entropy")) == 1


# --- a policy read statement by statement, together --------------------------------------------


def _api_policy(deny_condition: str, deny_action: str = "execute-api:Invoke") -> str:
    heredoc_end = "EOF"
    return f"""resource "aws_api_gateway_rest_api_policy" "private" {{
  rest_api_id = aws_api_gateway_rest_api.api.id
  policy      = <<{heredoc_end}
{{
  "Version": "2012-10-17",
  "Statement": [
    {{
      "Effect": "Deny",
      "Principal": "*",
      "Action": "{deny_action}",
      "Resource": "${{aws_api_gateway_rest_api.api[0].execution_arn}}/*",
      "Condition": {{ {deny_condition} }}
    }},
    {{
      "Effect": "Allow",
      "Principal": "*",
      "Action": "execute-api:Invoke",
      "Resource": "${{aws_api_gateway_rest_api.api[0].execution_arn}}/*"
    }}
  ]
}}
{heredoc_end}
}}
"""


VPC_ENDPOINT_ONLY = '"StringNotEquals": { "aws:SourceVpce": "${aws_vpc_endpoint.api.id}" }'


def test_an_allow_to_everyone_behind_a_deny_outside_the_endpoint_is_not_public(
    kb: KnowledgeBase,
) -> None:
    assert _rule(_scan(kb, _api_policy(VPC_ENDPOINT_ONLY)), "iam_wildcard") == []


@pytest.mark.parametrize(
    "condition",
    [
        # Denies only plain HTTP: the Allow still admits everyone over TLS.
        '"Bool": { "aws:SecureTransport": "false" }',
        # IfExists lets a request without the key through: every request from outside.
        '"StringNotEqualsIfExists": { "aws:SourceVpce": "vpce-1" }',
    ],
)
def test_a_deny_that_does_not_limit_callers_leaves_the_allow_public(
    kb: KnowledgeBase, condition: str
) -> None:
    assert len(_rule(_scan(kb, _api_policy(condition)), "iam_wildcard")) == 1


def test_a_deny_on_other_actions_leaves_the_allow_public(kb: KnowledgeBase) -> None:
    source = _api_policy(VPC_ENDPOINT_ONLY, deny_action="execute-api:ManageConnections")

    assert len(_rule(_scan(kb, source), "iam_wildcard")) == 1


def test_an_evaluated_policy_is_read_the_same_way(kb: KnowledgeBase) -> None:
    source = """resource "aws_s3_bucket_policy" "b" {
  bucket = "b"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = ["arn:aws:s3:::b", "arn:aws:s3:::b/*"]
        Condition = { StringNotEquals = { "aws:PrincipalOrgID" = "o-abc123" } }
      },
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::b/*"
      },
    ]
  })
}
"""
    assert _rule(_scan(kb, source), "iam_wildcard") == []


def _document(condition_test: str, condition_variable: str) -> str:
    return f"""data "aws_iam_policy_document" "api" {{
  statement {{
    effect    = "Deny"
    actions   = ["execute-api:Invoke"]
    resources = ["${{aws_api_gateway_rest_api.api.execution_arn}}/*"]
    principals {{
      type        = "AWS"
      identifiers = ["*"]
    }}
    condition {{
      test     = "{condition_test}"
      variable = "{condition_variable}"
      values   = [aws_vpc_endpoint.api.id]
    }}
  }}
  statement {{
    effect    = "Allow"
    actions   = ["execute-api:Invoke"]
    resources = ["${{aws_api_gateway_rest_api.api.execution_arn}}/*"]
    principals {{
      type        = "AWS"
      identifiers = ["*"]
    }}
  }}
}}
"""


def test_a_policy_document_reads_its_statements_together(kb: KnowledgeBase) -> None:
    findings = _scan(kb, _document("StringNotEquals", "aws:SourceVpce"))

    assert _rule(findings, "iam_document_wildcard_principal") == []


def test_a_policy_document_with_a_transport_deny_stays_public(kb: KnowledgeBase) -> None:
    findings = _scan(kb, _document("Bool", "aws:SecureTransport"))

    assert len(_rule(findings, "iam_document_wildcard_principal")) == 1


@pytest.mark.parametrize(
    ("principals", "expected"),
    [
        ("", 1),
        # The policy of a key: it reaches this key only, and names the account that owns it.
        ('principals {\n type = "AWS"\n identifiers = ["arn:aws:iam::123456789012:root"]\n }\n', 0),
    ],
)
def test_every_action_for_a_named_principal_is_the_policy_of_one_resource(
    kb: KnowledgeBase, principals: str, expected: int
) -> None:
    findings = _scan(
        kb,
        'data "aws_iam_policy_document" "key" {\n  statement {\n    actions = ["*"]\n'
        f'    resources = ["*"]\n    {principals}  }}\n}}\n',
    )

    assert len(_rule(findings, "iam_document_wildcard_action")) == expected


@pytest.mark.parametrize(
    ("first_count", "second_count", "expected"),
    [
        ("count = var.firewall ? 1 : 0", "count = var.firewall ? 0 : 1", 0),
        ("count = var.firewall ? 1 : 0", "count = var.firewall ? 1 : 0", 1),
        ("count = var.firewall ? 1 : 0", "", 1),
        ("", "", 1),
    ],
)
def test_default_routes_created_under_different_conditions_are_not_duplicates(
    kb: KnowledgeBase, first_count: str, second_count: str, expected: int
) -> None:
    route = (
        'resource "aws_route" "%s" {\n  %s\n  route_table_id = aws_route_table.public.id\n'
        '  destination_cidr_block = "0.0.0.0/0"\n  gateway_id = aws_internet_gateway.main.id\n}\n'
    )
    findings = _scan(kb, route % ("a", first_count) + route % ("b", second_count))

    assert len(_rule(findings, "route_table_duplicate_default_route")) == expected


def test_default_routes_of_two_collections_of_tables_are_not_duplicates(kb: KnowledgeBase) -> None:
    route = (
        'resource "aws_route" "%s" {\n  for_each = aws_route_table.%s\n'
        '  route_table_id = each.value.id\n  destination_cidr_block = "0.0.0.0/0"\n'
        "  nat_gateway_id = aws_nat_gateway.nat[each.key].id\n}\n"
    )
    apart = _scan(kb, route % ("a", "app") + route % ("b", "db"))
    same = _scan(kb, route % ("a", "app") + route % ("b", "app"))

    assert _rule(apart, "route_table_duplicate_default_route") == []
    assert len(_rule(same, "route_table_duplicate_default_route")) == 1


@pytest.mark.parametrize(
    ("shown", "expected"),
    [("toset(keys(var.secrets))", 0), ("keys(var.secrets)", 0), ("values(var.secrets)", 1)],
)
def test_the_names_of_secrets_are_not_secret(kb: KnowledgeBase, shown: str, expected: int) -> None:
    source = f'variable "secrets" {{}}\noutput "o" {{\n  value = nonsensitive({shown})\n}}\n'

    assert len(_rule(_scan(kb, source), "nonsensitive_on_secret")) == expected


def test_an_endpoint_answers_and_calls_nobody(kb: KnowledgeBase) -> None:
    group = (
        'resource "aws_security_group" "https" {\n  vpc_id = "vpc-1"\n  ingress {\n'
        '    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n'
        '    cidr_blocks = ["10.0.0.0/16"]\n  }\n}\n'
    )
    endpoint = (
        'resource "aws_vpc_endpoint" "logs" {\n  vpc_id = "vpc-1"\n'
        '  service_name = "com.amazonaws.eu-west-3.logs"\n  vpc_endpoint_type = "Interface"\n'
        "  security_group_ids = [aws_security_group.https.id]\n}\n"
    )

    assert _rule(_scan(kb, group + endpoint), "sg_egress_dropped") == []
    assert len(_rule(_scan(kb, group), "sg_egress_dropped")) == 1


@pytest.mark.parametrize(
    ("launch_type", "expected"),
    [('length(var.strategy) == 0 ? "FARGATE" : null', 0), ('"FARGATE"', 1)],
)
def test_an_argument_beside_a_block_that_may_not_be_generated(
    kb: KnowledgeBase, launch_type: str, expected: int
) -> None:
    source = (
        'variable "strategy" {\n  type = list(string)\n}\n'
        'resource "aws_ecs_service" "a" {\n  name = "a"\n  task_definition = "a:1"\n'
        f"  launch_type = {launch_type}\n"
        '  dynamic "capacity_provider_strategy" {\n    for_each = var.strategy\n    content {\n'
        "      capacity_provider = capacity_provider_strategy.value\n    }\n  }\n}\n"
    )

    assert len(_rule(_scan(kb, source), "conflicting_arguments")) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        # Terraform reads an attribute of an instance during the plan, where `try` replaces it.
        ("try(aws_eip.many[each.key].nope, null)", 0),
        ("aws_eip.many[each.key].nope", 1),
        ("try(aws_eip.one.nope, null)", 1),
    ],
)
def test_an_attribute_that_does_not_exist_inside_try(
    kb: KnowledgeBase, value: str, expected: int
) -> None:
    source = (
        'resource "aws_eip" "one" {\n}\n'
        'resource "aws_eip" "many" {\n  for_each = toset(["a"])\n}\n'
        f'resource "terraform_data" "a" {{\n  for_each = toset(["a"])\n  input = {value}\n}}\n'
    )

    assert len(_rule(_scan(kb, source), "undeclared_reference")) == expected


def test_a_resource_of_a_small_provider_that_is_not_declared(kb: KnowledgeBase) -> None:
    source = 'output "password" {\n  value = random_password.this.result\n}\n'

    assert len(_rule(_scan(kb, source), "undeclared_reference")) == 1


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ('"string"', 1),
        ('"list(string)"', 1),
        ("list[string]", 1),
        ("[string]", 1),
        ("list(string)", 0),
        ("map", 0),
    ],
)
def test_a_type_that_is_not_written_as_one(kb: KnowledgeBase, written: str, expected: int) -> None:
    source = f'variable "a" {{\n  type = {written}\n}}\n'

    assert len(_rule(_scan(kb, source), "invalid_variable_type")) == expected


@pytest.mark.parametrize(
    ("count", "expected"),
    [
        # Terraform reads a data source during the plan.
        ("data.aws_s3_bucket.a.arn == var.arn ? 0 : 1", 0),
        ("aws_s3_bucket.a.arn == var.arn ? 0 : 1", 1),
    ],
)
def test_a_count_read_from_a_data_source(kb: KnowledgeBase, count: str, expected: int) -> None:
    source = f'resource "aws_sns_topic" "a" {{\n  count = {count}\n}}\n'

    assert len(_rule(_scan(kb, source), "unknown_count_expression")) == expected


def test_an_example_account_named_twice_in_a_policy_is_reported_once(kb: KnowledgeBase) -> None:
    policy = 'jsonencode(["arn:aws:iam::111122223333:root", "arn:aws:iam::111122223333:role/a"])'
    source = f'resource "aws_iam_role" "a" {{\n  assume_role_policy = {policy}\n}}\n'

    assert len(_rule(_scan(kb, source), "iam_example_account_id")) == 1
