"""What must not block a merge, each found in a public repository, beside the mistake that must."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.diff.git import all_terraform_files, head_file
from tfpdf.report.finding import Finding, Severity
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.rules.entropy import could_be_a_secret
from tfpdf.rules.incomplete import unreadable_file
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema
from tfpdf.tfvars import scan_file

# Written in two parts so that no secret scanner takes them for leaked keys.
AWS_SECRET_KEY = "H2yOynBcI5QyVHjjMtMg" + "l7K0KlBmoKiGBHOtX5ty"
HEX_SECRET = "9f86d081884c7d65" + "9a2feaa0c55ad015"
PUBLIC_KEY = "Lw7LDSaDUrbDdqpPA6JEmM" + "F5BA5GPtd7sAjvsnh7uDA="


@pytest.fixture(scope="module")
def knowledge_base() -> KnowledgeBase:
    return load_schema()


def _severities(
    knowledge_base: KnowledgeBase, rule_name: str, files: dict[str, str], repository: Path
) -> list[Severity]:
    for path, source in files.items():
        (repository / path).parent.mkdir(parents=True, exist_ok=True)
        (repository / path).write_text(source)
    changed = [ChangedFile(path=path, head_content=text.encode()) for path, text in files.items()]
    result = run(
        changed, knowledge_base, default_rules(), options=RunOptions(repo_dir=str(repository))
    )
    return [found.severity for found in result.findings if found.rule_name == rule_name]


# --- address[0] ------------------------------------------------------------

ROLE = """
variable "create" { default = true }
variable "name"   { default = "app" }
variable "arn"    { default = null }
variable "public" { default = false }
locals { enabled = var.create }
resource "aws_iam_role" "this" {
  count              = %s
  assume_role_policy = "{}"
}
"""


@pytest.mark.parametrize(
    ("count", "read", "expected"),
    [
        ("var.create ? 1 : 0", 'output "arn" { value = aws_iam_role.this[0].arn }', ["high"]),
        ("var.create ? 1 : 0", "locals { arn = aws_iam_role.this[0].arn }", ["high"]),
        (
            "var.create ? 1 : 0",
            'module "app" {\n  source = "./app"\n  arn = aws_iam_role.this[0].arn\n}',
            ["high"],
        ),
        # The wrong branch of the right condition.
        (
            "var.create ? 1 : 0",
            'output "arn" { value = var.create ? "" : aws_iam_role.this[0].arn }',
            ["medium"],
        ),
        # Another condition: it fails for some inputs only.
        (
            "var.create ? 1 : 0",
            'output "arn" { value = var.public ? aws_iam_role.this[0].arn : "" }',
            ["medium"],
        ),
        ("1", 'output "arn" { value = aws_iam_role.this[0].arn }', []),
        (
            "var.create ? 1 : 0",
            'output "arn" {\n  value = try(\n    aws_iam_role.this[0].arn,\n    null,\n  )\n}',
            [],
        ),
        (
            "local.enabled ? 1 : 0",
            'output "arn" { value = var.create ? aws_iam_role.this[0].arn : "" }',
            [],
        ),
        (
            "var.arn == null ? 1 : 0",
            'output "arn" { value = var.arn != null ? var.arn : aws_iam_role.this[0].arn }',
            [],
        ),
        (
            "var.create && var.public ? 1 : 0",
            'output "arn" { value = (var.public && var.create) ? aws_iam_role.this[0].arn : "" }',
            [],
        ),
        (
            "var.create ? 1 : 0",
            'output "arn" { value = length(aws_iam_role.this) > 0 ? aws_iam_role.this[0].arn : "" }',
            [],
        ),
        (
            "var.create ? 1 : 0",
            'resource "aws_iam_role_policy" "this" {\n  count  = var.create ? 1 : 0\n'
            '  role   = aws_iam_role.this[0].id\n  policy = "{}"\n}',
            [],
        ),
        (
            "var.create ? 1 : 0",
            "moved {\n  from = aws_iam_role.this\n  to   = aws_iam_role.this[0]\n}",
            [],
        ),
    ],
)
def test_first_instance(
    knowledge_base: KnowledgeBase, tmp_path: Path, count: str, read: str, expected: list[str]
) -> None:
    files = {"main.tf": ROLE % count + read}
    found = _severities(knowledge_base, "unsafe_zero_index_on_conditional", files, tmp_path)
    assert [severity.value for severity in found] == expected


# --- secrets ---------------------------------------------------------------


def _tfvars(source: str) -> list[Finding]:
    return scan_file("prod.tfvars", source.encode())


@pytest.mark.parametrize(
    "line",
    [
        'role = "organizations/366118655033/roles/myRoleOneWithALongName"',
        'policy = "locations/global/securityPolicies/1234567890"',
        f'zone_id = "{HEX_SECRET}"',
        f'records = [{{ name = "_{HEX_SECRET}", value = "target.example.com" }}]',
        f'proof = "google-site-verification={PUBLIC_KEY[:43]}"',
        f'verifier = "{PUBLIC_KEY}"',
    ],
)
def test_public_value_in_a_variable_file(line: str) -> None:
    assert _tfvars(line) == []


@pytest.mark.parametrize("value", [AWS_SECRET_KEY, HEX_SECRET, f"key: {AWS_SECRET_KEY}"])
def test_secret_in_a_variable_file(value: str) -> None:
    assert len(_tfvars(f'setting = "{value}"')) == 1


@pytest.mark.parametrize(
    "value",
    [
        "bao:secret/data/app#password",
        "$__env{DATABASE_PASSWORD}",
        "${DATABASE_PASSWORD}",
        "{{ .database_password }}",
        "HF_TOKEN",
        "GITHUB_API_KEY",
        "mock_access_key",
    ],
)
def test_where_a_secret_is_kept_is_not_the_secret(
    knowledge_base: KnowledgeBase, value: str
) -> None:
    written = value.replace("${", "$${")
    source = f'resource "aws_db_instance" "main" {{\n  password = "{written}"\n}}\n'
    result = run(
        [ChangedFile(path="main.tf", head_content=source.encode())], knowledge_base, default_rules()
    )
    assert "hardcoded_credential" not in [found.rule_name for found in result.findings]


@pytest.mark.parametrize("value", ["shhhhh", "abcABC123!", "HUNTER2", "Token_Of_Mine"])
def test_a_password_is_still_a_secret(value: str) -> None:
    assert could_be_a_secret(value)[1]


# --- names declared elsewhere ----------------------------------------------

VARIABLE = 'variable "region" { default = "eu-west-3" }\n'
READS_REGION = 'resource "aws_s3_bucket" "logs" {\n  bucket = "logs-${var.region}"\n}\n'


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        # A module that misses its variable.
        ({"main.tf": READS_REGION}, ["high"]),
        # A piece for the folder above, which declares the name.
        ({"variables.tf": VARIABLE, "pools/paris/bucket.tf": READS_REGION}, ["medium"]),
        # No folder above declares the name.
        ({"pools/paris/bucket.tf": READS_REGION}, ["high"]),
        # A folder that says it is shared.
        ({"_shared/bucket.tf": READS_REGION}, ["medium"]),
        # A module that is called does not see the variables of its caller.
        (
            {
                "main.tf": VARIABLE + 'module "logs" { source = "./logs" }\n',
                "logs/bucket.tf": READS_REGION,
            },
            ["high"],
        ),
        # A folder with more than resources is a module of its own.
        (
            {
                "variables.tf": VARIABLE,
                "example/main.tf": READS_REGION + 'output "name" { value = "logs" }\n',
            },
            ["high"],
        ),
    ],
)
def test_undeclared_name(
    knowledge_base: KnowledgeBase, tmp_path: Path, files: dict[str, str], expected: list[str]
) -> None:
    found = _severities(knowledge_base, "undeclared_reference", files, tmp_path)
    assert [severity.value for severity in found] == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("module.app.emails", ["high"]), ("try(module.app.emails, null)", ["medium"])],
)
def test_module_output_that_does_not_exist(
    knowledge_base: KnowledgeBase, tmp_path: Path, value: str, expected: list[str]
) -> None:
    files = {
        "main.tf": f'module "app" {{ source = "./app" }}\noutput "emails" {{ value = {value} }}\n',
        "app/main.tf": 'output "email" { value = "a@example.com" }\n',
    }
    found = _severities(knowledge_base, "module_call_mismatch", files, tmp_path)
    assert [severity.value for severity in found] == expected


# --- links -----------------------------------------------------------------


def test_link_to_a_missing_file_is_reported_without_blocking(tmp_path: Path) -> None:
    (tmp_path / "inside.tf").symlink_to("not-there.tf")
    (tmp_path / "outside.tf").symlink_to("/etc/hosts")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)

    on_disk = {file.path: file for file in all_terraform_files(str(tmp_path))}
    for path, expected in (("inside.tf", Severity.MEDIUM), ("outside.tf", Severity.HIGH)):
        in_the_index = head_file(str(tmp_path), "", path)
        for file in (on_disk[path], in_the_index):
            assert unreadable_file(path, file.read_error).severity is expected


# --- another provider, a resource named "modules" ---------------------------


@pytest.mark.parametrize(
    ("provider", "expected"), [("google", ["high"]), ("google-nightly", []), ("google-beta", [])]
)
def test_block_of_a_provider_variant(
    knowledge_base: KnowledgeBase, tmp_path: Path, provider: str, expected: list[str]
) -> None:
    source = (
        f'resource "google_compute_instance" "main" {{\n  provider = {provider}\n'
        '  name = "main"\n  machine_type = "e2-micro"\n'
        '  zones {\n    zone = "us-central1-a"\n  }\n}\n'
    )
    found = _severities(knowledge_base, "unknown_block", {"main.tf": source}, tmp_path)
    assert [severity.value for severity in found] == expected


@pytest.mark.parametrize(
    ("value", "expected"), [("modules.network.id", 1), ("gitlab_project.modules.id", 0)]
)
def test_plural_modules(
    knowledge_base: KnowledgeBase, tmp_path: Path, value: str, expected: int
) -> None:
    files = {"main.tf": f'output "id" {{ value = {value} }}\n'}
    found = _severities(knowledge_base, "invalid_cross_module_reference", files, tmp_path)
    assert len(found) == expected


# --- the review of every blocking finding on the public repositories --------

MODULE_INPUT_LEFT_EMPTY = """
variable "name" { default = %s }
resource "aws_db_instance" "replica" { identifier = "${var.name}-Read-replica" }
"""


@pytest.mark.parametrize(("default", "expected"), [('""', 0), ('"orders_db"', 1)])
def test_a_name_whose_input_is_left_empty(
    knowledge_base: KnowledgeBase, tmp_path: Path, default: str, expected: int
) -> None:
    files = {"main.tf": MODULE_INPUT_LEFT_EMPTY % default}
    assert len(_severities(knowledge_base, "name_refused_by_cloud", files, tmp_path)) == expected


def test_a_role_name_reached_through_a_local(knowledge_base: KnowledgeBase, tmp_path: Path) -> None:
    source = """
variable "role_name" { default = "" }
locals { role_name = coalesce(var.role_name, "*") }
resource "aws_iam_role" "this" { name = local.role_name }
"""
    assert not _severities(knowledge_base, "name_refused_by_cloud", {"main.tf": source}, tmp_path)


@pytest.mark.parametrize(("default", "expected"), [('""', 0), ('"robot@"', 0), (None, 1)])
def test_a_member_whose_account_is_left_empty(
    knowledge_base: KnowledgeBase, tmp_path: Path, default: str | None, expected: int
) -> None:
    member = "serviceAccount:" if default is None else "serviceAccount:${var.account}"
    source = f"""
variable "account" {{ default = {default or '"unused"'} }}
resource "google_project_iam_member" "builder" {{
  project = "orders"
  role    = "roles/viewer"
  member  = "{member}"
}}
"""
    found = _severities(knowledge_base, "value_refused_by_cloud", {"main.tf": source}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("resource", "expected"),
    [
        ('resource "aws_vpc" "main" { cidr_block = "0.0.0.0/0" }', 0),
        ('resource "aws_example" "main" { cidr_block = "0.0.0.0/0" }', 1),
    ],
)
def test_the_range_of_a_network_is_not_an_opening(
    knowledge_base: KnowledgeBase, tmp_path: Path, resource: str, expected: int
) -> None:
    found = _severities(knowledge_base, "open_cidr", {"main.tf": resource + "\n"}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ('[for db in local.databases : db.user if db.password == ""]', 0),
        ('[for db in local.databases : db.password if db.user != ""]', 1),
        ("[for db in random_password.all : db.result]", 1),
        ("data.aws_ssm_parameter.image.value", 0),
        ("data.aws_ssm_parameter.other.value", 1),
    ],
)
def test_nonsensitive_on_what_is_no_secret(
    knowledge_base: KnowledgeBase, tmp_path: Path, call: str, expected: int
) -> None:
    source = f"""
variable "image" {{ default = "/aws/service/ami-amazon-linux-latest/al2023" }}
variable "other" {{ default = "/orders/database" }}
data "aws_ssm_parameter" "image" {{ name = var.image }}
data "aws_ssm_parameter" "other" {{ name = var.other }}
output "shown" {{ value = nonsensitive({call}) }}
"""
    found = _severities(knowledge_base, "nonsensitive_on_secret", {"main.tf": source}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        ('api_key = "test"', 0),
        ('auth_token = "test"', 0),
        ('password = "test"', 1),
        ('api_key = "k9Fz2LqW8x"', 1),
        ('aws_access_key = "minio"', 0),
        ('aws_secret_access_key = "minio"', 1),
        ('client_secret = "my-client-secret"', 0),
        ('client_secret = "super-secret"', 1),
        ('client_secret = "$secrets:mcp-client-secret"', 0),
        ('TS_KUBE_SECRET = "tailscale-state"', 0),
        ('APP_SECRET = "tailscale-state"', 1),
    ],
)
@pytest.mark.parametrize("place", ["resource", "locals", "tfvars"])
def test_the_name_of_a_secret_is_not_the_secret(
    knowledge_base: KnowledgeBase, tmp_path: Path, place: str, argument: str, expected: int
) -> None:
    if place == "tfvars":
        found = scan_file("terraform.tfvars", (argument + "\n").encode())
        assert len(found) == expected
        return
    header = 'resource "aws_example" "main"' if place == "resource" else "locals"
    files = {"main.tf": f"{header} {{\n  {argument}\n}}\n"}
    assert len(_severities(knowledge_base, "hardcoded_credential", files, tmp_path)) == expected


@pytest.mark.parametrize(("variable", "expected"), [("account_id", 0), ("seed", 1)])
def test_an_identifier_reached_through_a_variable(
    knowledge_base: KnowledgeBase, tmp_path: Path, variable: str, expected: int
) -> None:
    source = (
        f'variable "{variable}" {{ default = "{HEX_SECRET}" }}\n'
        f'resource "aws_example" "main" {{ text = var.{variable} }}\n'
    )
    found = _severities(knowledge_base, "credential_value_hex", {"main.tf": source}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("policy_arn", "more", "expected"),
    [
        ("aws_iam_policy.own.arn", "", ["medium"]),
        ("element(aws_iam_policy.own[*].arn, 0)", "", ["medium"]),
        ('"arn:aws:iam::aws:policy/ReadOnlyAccess"', "", ["high"]),
        ("var.policy_arn", "", ["high"]),
        # The two attachments undo each other at every apply.
        (
            "aws_iam_policy.own.arn",
            'resource "aws_iam_role_policy_attachment" "again" {\n'
            '  role = "other"\n  policy_arn = aws_iam_policy.own.arn\n}\n',
            ["high"],
        ),
    ],
)
def test_exclusive_attachment_of_a_policy(
    knowledge_base: KnowledgeBase, tmp_path: Path, policy_arn: str, more: str, expected: list[str]
) -> None:
    source = f"""
resource "aws_iam_policy" "own" {{ policy = "{{}}" }}
resource "aws_iam_policy_attachment" "main" {{
  name       = "main"
  roles      = ["app"]
  policy_arn = {policy_arn}
}}
{more}"""
    found = _severities(
        knowledge_base, "iam_policy_attachment_exclusive", {"main.tf": source}, tmp_path
    )
    assert [severity.value for severity in found] == expected


@pytest.mark.parametrize(
    ("role", "expected"),
    [("role/aws-service-role/s3.fsx.amazonaws.com/*", 0), ("role/*", 1), ("role/app-*", 1)],
)
def test_service_linked_roles_raise_no_permission(
    knowledge_base: KnowledgeBase, tmp_path: Path, role: str, expected: int
) -> None:
    source = f"""
data "aws_iam_policy_document" "main" {{
  statement {{
    actions   = ["iam:AttachRolePolicy", "iam:PutRolePolicy"]
    resources = ["arn:aws:iam::*:{role}"]
  }}
}}
"""
    rule = "iam_privilege_escalation_wildcard_roles"
    assert len(_severities(knowledge_base, rule, {"main.tf": source}, tmp_path)) == expected


@pytest.mark.parametrize(
    ("principal", "expected"),
    [("events.${local.dns_suffix}", 0), ("sqs.${local.dns_suffix}", 1)],
)
def test_a_service_principal_with_the_suffix_of_the_partition(
    knowledge_base: KnowledgeBase, tmp_path: Path, principal: str, expected: int
) -> None:
    source = f"""
data "aws_partition" "current" {{}}
locals {{ dns_suffix = data.aws_partition.current.dns_suffix }}
resource "aws_sqs_queue" "main" {{ name = "events" }}
resource "aws_cloudwatch_event_rule" "main" {{ schedule_expression = "rate(1 hour)" }}
resource "aws_cloudwatch_event_target" "main" {{
  rule = aws_cloudwatch_event_rule.main.name
  arn  = aws_sqs_queue.main.arn
}}
data "aws_iam_policy_document" "main" {{
  statement {{
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.main.arn]
    principals {{
      type        = "Service"
      identifiers = ["{principal}"]
    }}
  }}
}}
resource "aws_sqs_queue_policy" "main" {{
  queue_url = aws_sqs_queue.main.url
  policy    = data.aws_iam_policy_document.main.json
}}
"""
    rule = "queue_or_topic_policy_missing_publisher"
    assert len(_severities(knowledge_base, rule, {"main.tf": source}, tmp_path)) == expected


@pytest.mark.parametrize(
    ("name", "expected"), [("${local.name_prefix}*", 0), ("${local.name}*", 1), ("database*", 1)]
)
def test_a_wildcard_after_a_prefix(
    knowledge_base: KnowledgeBase, tmp_path: Path, name: str, expected: int
) -> None:
    source = (
        'locals {\n  name_prefix = "orders-"\n  name = "orders"\n}\n'
        f'output "arn" {{ value = "arn:aws:secretsmanager:*:123456789012:secret:{name}" }}\n'
    )
    rule = "secretsmanager_wildcard_without_dash"
    assert len(_severities(knowledge_base, rule, {"main.tf": source}, tmp_path)) == expected


@pytest.mark.parametrize(
    ("ports", "expected"), [([5432], 0), ([2049], 0), ([443], 1), ([5432, 443], 1)]
)
def test_a_group_that_only_receives_database_traffic(
    knowledge_base: KnowledgeBase, tmp_path: Path, ports: list[int], expected: int
) -> None:
    ingress = "".join(
        f'  ingress {{\n    from_port = {port}\n    to_port = {port}\n    protocol = "tcp"\n'
        '    cidr_blocks = ["10.0.0.0/8"]\n  }\n'
        for port in ports
    )
    files = {"main.tf": f'resource "aws_security_group" "main" {{\n{ingress}}}\n'}
    assert len(_severities(knowledge_base, "sg_egress_dropped", files, tmp_path)) == expected


@pytest.mark.parametrize(
    ("keepers", "expected"), [("keepers = { family = var.family }", 0), ("", 1)]
)
def test_a_name_that_changes_with_the_resource(
    knowledge_base: KnowledgeBase, tmp_path: Path, keepers: str, expected: int
) -> None:
    source = f"""
variable "family" {{ default = "redis7" }}
resource "random_id" "suffix" {{
  byte_length = 2
  {keepers}
}}
resource "aws_elasticache_parameter_group" "main" {{
  name   = "orders-${{random_id.suffix.hex}}"
  family = var.family
  lifecycle {{ create_before_destroy = true }}
}}
"""
    rule = "static_name_with_create_before_destroy"
    assert len(_severities(knowledge_base, rule, {"main.tf": source}, tmp_path)) == expected


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("SECRETS=$(curl -s https://example.com/names)\\necho $SECRETS", 0),
        ("for SECRET in A B; do echo $SECRET; done", 0),
        ("curl -d $DB_SECRET https://example.com", 1),
        ("psql -c 'select 1'", 1),
    ],
)
def test_a_shell_variable_the_script_fills_itself(
    knowledge_base: KnowledgeBase, tmp_path: Path, command: str, expected: int
) -> None:
    source = (
        'resource "null_resource" "main" {\n  provisioner "local-exec" {\n'
        f'    command = "{command}"\n  }}\n}}\n'
    )
    found = _severities(knowledge_base, "local_exec_db_or_secret", {"main.tf": source}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("PLEASE ENTER CLIENT SECRET", 0),
        ("PASTE TOKEN FROM THE PORTAL", 0),
        ("notset", 0),
        ("undefined", 0),
        ("/prod/billing/github-token", 0),
        ("pasteurized-milk-42", 1),
        ("enter-sandman-1991", 1),
        ("/kQ9/xT2mVbR7+Lw", 1),
    ],
)
def test_a_value_that_is_still_to_be_filled_in(
    knowledge_base: KnowledgeBase, tmp_path: Path, value: str, expected: int
) -> None:
    source = """
variable "client_secret" {}
provider "azurerm" {
  features {}
  client_secret = var.client_secret
}
"""
    assignment = f'client_secret = "{value}"\n'
    written = f'module "app" {{\n  source = "./app"\n  client_secret = "{value}"\n}}\n'
    assert len(scan_file("terraform.tfvars", assignment.encode())) == expected
    for files in ({"main.tf": source, "terraform.tfvars": assignment}, {"main.tf": written}):
        found = _severities(knowledge_base, "hardcoded_credential", files, tmp_path)
        assert len(found) == expected


@pytest.mark.parametrize(("resource_type", "expected"), [("aws_lb_target_group", 0), ("aws_lb", 1)])
def test_a_name_that_starts_with_internal(
    knowledge_base: KnowledgeBase, tmp_path: Path, resource_type: str, expected: int
) -> None:
    source = f'resource "{resource_type}" "main" {{\n  name = "internal-orders"\n}}\n'
    found = _severities(knowledge_base, "name_refused_by_cloud", {"main.tf": source}, tmp_path)
    assert len(found) == expected


def test_a_target_group_name_keeps_its_other_limits(
    knowledge_base: KnowledgeBase, tmp_path: Path
) -> None:
    source = f'resource "aws_lb_target_group" "main" {{\n  name = "{"a" * 33}"\n}}\n'
    assert _severities(knowledge_base, "name_refused_by_cloud", {"main.tf": source}, tmp_path)


@pytest.mark.parametrize(
    ("name", "expected"), [("orders-${substr(uuid(), 0, 8)}", 0), ("orders-uuid", 1)]
)
def test_a_name_that_is_new_on_each_run(
    knowledge_base: KnowledgeBase, tmp_path: Path, name: str, expected: int
) -> None:
    source = f"""
resource "aws_lb_target_group" "main" {{
  name = "{name}"
  lifecycle {{ create_before_destroy = true }}
}}
"""
    rule = "static_name_with_create_before_destroy"
    assert len(_severities(knowledge_base, rule, {"main.tf": source}, tmp_path)) == expected


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        ("sha256(random_password.main.result)", 0),
        ('"ssh ${local.secrets.admin.username}@example.com"', 0),
        ('data.aws_secretsmanager_secret_version.all["db_username"].secret_string', 0),
        ("aws_ssm_parameter.plain.value", 0),
        ("aws_ssm_parameter.secure.value", 1),
        ("base64encode(random_password.main.result)", 1),
        ('"${sha256(random_password.main.result)}${random_password.main.result}"', 1),
        ('"${local.secrets.admin.username}:${local.secrets.admin.password}"', 1),
        ('data.aws_secretsmanager_secret_version.all["db_password"].secret_string', 1),
    ],
)
def test_nonsensitive_on_what_holds_no_secret(
    knowledge_base: KnowledgeBase, tmp_path: Path, argument: str, expected: int
) -> None:
    source = f"""
resource "aws_ssm_parameter" "plain" {{
  name  = "plain"
  type  = "String"
  value = "blue"
}}
resource "aws_ssm_parameter" "secure" {{
  name  = "secure"
  type  = "SecureString"
  value = var.token
}}
output "shown" {{ value = nonsensitive({argument}) }}
"""
    found = _severities(knowledge_base, "nonsensitive_on_secret", {"main.tf": source}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("resource_type", "protocol", "port", "expected"),
    [
        ("aws_network_acl", "-1", 0, 0),
        ("aws_network_acl", "all", 0, 0),
        ("aws_network_acl", "tcp", 22, 1),
        ("aws_security_group", "-1", 0, 1),
    ],
)
def test_a_network_acl_that_admits_the_internet(
    knowledge_base: KnowledgeBase,
    tmp_path: Path,
    resource_type: str,
    protocol: str,
    port: int,
    expected: int,
) -> None:
    source = f"""
resource "{resource_type}" "main" {{
  vpc_id = "vpc-1"
  ingress {{
    protocol   = "{protocol}"
    from_port  = {port}
    to_port    = {port}
    cidr_block = "0.0.0.0/0"
  }}
}}
"""
    found = _severities(knowledge_base, "open_cidr_in_block", {"main.tf": source}, tmp_path)
    assert len(found) == expected


@pytest.mark.parametrize(
    ("argument", "expected"), [("additional_security_group_ids", 0), ("security_group_ids", 1)]
)
def test_a_group_added_to_the_ones_of_a_module(
    knowledge_base: KnowledgeBase, tmp_path: Path, argument: str, expected: int
) -> None:
    source = f"""
resource "aws_security_group" "scraping" {{
  ingress {{
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }}
}}
module "service" {{
  source = "./service"
  {argument} = [aws_security_group.scraping.id]
}}
"""
    found = _severities(knowledge_base, "sg_egress_dropped", {"main.tf": source}, tmp_path)
    assert len(found) == expected


def test_a_removed_argument_is_reported_once(knowledge_base: KnowledgeBase, tmp_path: Path) -> None:
    files = {"main.tf": 'resource "aws_eip" "main" {\n  vpc   = true\n  speed = 3\n}\n'}
    assert _severities(knowledge_base, "deprecated_attribute", files, tmp_path) == [Severity.HIGH]
    assert len(_severities(knowledge_base, "unknown_attribute", files, tmp_path)) == 1
