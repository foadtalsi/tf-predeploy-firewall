"""Block labels without quotes, credentials given to a backend, `[0]` on a list-sized resource
and deprecated arguments that the provider still accepts."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf import schema, tfvars
from tfpdf.diff import ChangedFile, is_tfvars
from tfpdf.report.finding import Finding, Severity
from tfpdf.rules import default_rules, run
from tfpdf.rules.engine import RunOptions

KNOWLEDGE_BASE = schema.load()

#: Invented, and written in two parts so that no secret scanner takes them for real keys.
ACCESS_KEY = "AKIA" + "QWERTYUIOPASDFGH"
SECRET_KEY = "Zk9mQ2vT7xR4pL8wN3cF" + "6bH1jD5gS0aYtUiOpEwQ"
CLIENT_SECRET = "Zk98Q~mQ2vT7xR4p" + "L8wN3cF6bH1jD5gS0aYtUi"


def _scan(files: dict[str, str], directory: Path) -> list[Finding]:
    for name, source in files.items():
        (directory / name).write_text(source)
    changed = [
        ChangedFile(path=name, head_content=source.encode()) for name, source in files.items()
    ]
    return run(
        changed, KNOWLEDGE_BASE, default_rules(), RunOptions(repo_dir=str(directory))
    ).findings


def _of_rule(findings: list[Finding], rule_name: str) -> list[Finding]:
    return [finding for finding in findings if finding.rule_name == rule_name]


# --- labels without quotes ------------------------------------------------


def _unquoted(source: str) -> str:
    """Drop the quotes around the labels of the block headers."""
    return "\n".join(
        line.replace('"', "") if line.endswith("{") else line for line in source.split("\n")
    )


@pytest.mark.parametrize(
    ("rule_name", "source"),
    [
        (
            "unsafe_zero_index_on_conditional",
            'variable "create" {\n  type = bool\n}\n'
            'resource "aws_eip" "nat" {\n  count = var.create ? 1 : 0\n}\n'
            'output "address" {\n  value = aws_eip.nat[0].id\n}\n',
        ),
        (
            "duplicate_block_declaration",
            'variable "region" {\n  type = string\n}\nvariable "region" {\n  type = string\n}\n',
        ),
        (
            "duplicate_block_declaration",
            'terraform {\n  backend "s3" {\n  }\n}\nterraform {\n  backend "s3" {\n  }\n}\n',
        ),
        (
            "invalid_aws_enum_or_type",
            'variable "protect" {\n  type = bool\n}\n'
            'resource "aws_cognito_user_pool" "users" {\n'
            '  name                = "users"\n  deletion_protection = var.protect\n}\n',
        ),
        (
            "invalid_aws_enum_or_type",
            'variable "mtu" {\n  default = 8500\n}\n'
            'resource "aws_dx_private_virtual_interface" "link" {\n  mtu = var.mtu\n}\n',
        ),
    ],
)
def test_labels_are_read_with_and_without_quotes(
    rule_name: str, source: str, tmp_path: Path
) -> None:
    assert len(_of_rule(_scan({"main.tf": source}, tmp_path), rule_name)) == 1
    assert len(_of_rule(_scan({"main.tf": _unquoted(source)}, tmp_path), rule_name)) == 1


def test_backend_of_another_language_is_not_a_terraform_backend(tmp_path: Path) -> None:
    source = (
        "locals {\n  varnish = <<-VCL\n    backend first {\n    }\n    backend second {\n    }\n"
        "  VCL\n}\n"
    )
    assert _of_rule(_scan({"main.tf": source}, tmp_path), "duplicate_block_declaration") == []


# --- backend credentials --------------------------------------------------


@pytest.mark.parametrize(
    ("backend", "argument"),
    [
        ("s3", f'access_key = "{ACCESS_KEY}"'),
        ("s3", f'secret_key = "{SECRET_KEY}"'),
        ("azurerm", f'client_secret = "{CLIENT_SECRET}"'),
        ("http", 'password = "Winter-Harbor-2291"'),
        ("pg", 'conn_str = "postgres://app:Winter-Harbor-2291@db.internal/state"'),
    ],
)
def test_backend_credential_blocks(backend: str, argument: str, tmp_path: Path) -> None:
    source = f'terraform {{\n  backend "{backend}" {{\n    {argument}\n  }}\n}}\n'
    findings = _scan({"main.tf": source}, tmp_path)
    assert [(finding.line, finding.severity) for finding in findings] == [(3, Severity.CRITICAL)]
    assert findings[0].resource == "terraform.backend"


def test_backend_without_credentials_is_silent(tmp_path: Path) -> None:
    source = (
        'terraform {\n  backend "s3" {\n    bucket       = "state"\n    key          = "prod.tfstate"\n'
        '    region       = "eu-west-1"\n    kms_key_id   = "alias/state"\n    use_lockfile = true\n'
        "  }\n}\n"
    )
    assert _scan({"main.tf": source}, tmp_path) == []


def test_backend_configuration_file_is_scanned() -> None:
    assert is_tfvars("prod.s3.tfbackend")
    source = (
        f'bucket     = "state"\naccess_key = "{ACCESS_KEY}"\n'
        f'secret_key = "{SECRET_KEY}"\n'
    )
    findings = tfvars.scan_file("prod.s3.tfbackend", source.encode())
    assert [finding.line for finding in findings] == [2, 3]
    assert all("tfvars" not in finding.message for finding in findings)


# --- [0] on a resource sized by a list or a number ------------------------

_VARIABLES = (
    'variable "zones" {\n  type = list(string)\n}\nvariable "single" {\n  type = bool\n}\n'
    'variable "none" {\n  type    = list(string)\n  default = []\n}\n'
)


@pytest.mark.parametrize(
    ("count", "reported"),
    [
        ("length(var.zones)", False),
        ("2", False),
        ("var.single ? 1 : length(var.zones)", False),
        ("local.per_zone", False),
        ("var.single ? 1 : 0", True),
        ("var.single ? length(var.zones) : 0", True),
        ("local.optional", True),
        ("length(var.none)", True),
        ("0", True),
    ],
)
def test_zero_index_is_reported_when_the_count_can_be_zero(
    count: str, reported: bool, tmp_path: Path
) -> None:
    findings = _scan(
        {
            "main.tf": _VARIABLES
            + "locals {\n  per_zone = length(var.zones)\n  optional = var.single ? 1 : 0\n}\n"
            + f'resource "aws_subnet" "public" {{\n  count = {count}\n}}\n'
            + 'resource "aws_nat_gateway" "main" {\n  subnet_id = aws_subnet.public[0].id\n}\n',
            "outputs.tf": 'output "subnet" {\n  value = aws_subnet.public[0].id\n}\n',
        },
        tmp_path,
    )
    found = {finding.resource for finding in _of_rule(findings, "unsafe_zero_index_on_conditional")}
    assert found == ({"aws_nat_gateway.main", "output.subnet"} if reported else set())


# --- deprecated arguments -------------------------------------------------


def _requires(version: str) -> str:
    return (
        'terraform {\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n'
        f'      version = "{version}"\n    }}\n  }}\n}}\n'
    )


@pytest.mark.parametrize(
    ("version", "resource", "severity"),
    [
        ("~> 6.0", 'resource "aws_iam_role" "app" {\n  inline_policy {}\n}\n', Severity.MEDIUM),
        ("~> 6.0", 'resource "aws_s3_bucket" "app" {\n  acl = "private"\n}\n', Severity.MEDIUM),
        ("~> 5.0", 'resource "aws_eip" "app" {\n  vpc = true\n}\n', Severity.MEDIUM),
        ("~> 6.0", 'resource "aws_eip" "app" {\n  vpc = true\n}\n', Severity.HIGH),
        ("~> 6.0", 'resource "aws_db_instance" "app" {\n  name = "app"\n}\n', Severity.HIGH),
    ],
)
def test_only_a_removed_argument_blocks(
    version: str, resource: str, severity: Severity, tmp_path: Path
) -> None:
    findings = _scan({"main.tf": _requires(version) + resource}, tmp_path)
    (finding,) = _of_rule(findings, "deprecated_attribute")
    assert finding.severity == severity
    assert ("removed" in finding.message) == (
        resource.startswith(('resource "aws_eip"', 'resource "aws_db'))
    )
