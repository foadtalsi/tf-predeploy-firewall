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
