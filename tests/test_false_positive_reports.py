"""False positives reported from real repositories, and the line each fix draws.

Placeholders are not secrets, the entropy fallback measures only names that announce a secret,
and an IAM statement is judged on its own effect and condition.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tfpdf.cli.main import main
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.rules.entropy import looks_like_placeholder
from tfpdf.rules.iam import policy_statements
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _rule_names(kb: KnowledgeBase, source: str) -> list[str]:
    result = run([ChangedFile(path="main.tf", head_content=source.encode())], kb, default_rules())
    return [finding.rule_name for finding in result.findings]


def _findings(kb: KnowledgeBase, source: str, rule_name: str) -> list[Finding]:
    result = run([ChangedFile(path="main.tf", head_content=source.encode())], kb, default_rules())
    return [finding for finding in result.findings if finding.rule_name == rule_name]


@pytest.mark.parametrize(
    "value",
    [
        "REPLACE ME",
        "replace-with-your-token",
        "changeme",
        "change_me",
        "dummy-cloudflare-tokens-0123456789abcdef",
        "sk-placeholder-not-a-real-key",
        "not_a_real_secret",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "<YOUR_API_KEY>",
        "<redacted>",
        "your-api-key-here",
        "YOUR_SECRET",
        "insert-token-here",
        "xxxxxxxxxxxxxxxx",
        "XXXXXXXXXXXXXXXXXXXX",
        "********",
        "REDACTED",
        "TODO",
        "fake-password",
        "sample-key",
        "CHANGE_IT",
        "yourpassword",
        "examplepassword123",
    ],
)
def test_placeholders_are_recognized(value: str) -> None:
    assert looks_like_placeholder(value)


@pytest.mark.parametrize(
    "value",
    [
        "Orders-db-2026-Pa55",
        "AKIA0Y9X18KP0M9Z1Q8T",
        "x8Qz!Lm2#Vp9@Rt4$Wn7%Yb1^Hd6&Kf3*Gs5",
        # Weak passwords written in full are real credentials, however poor.
        "password123",
        "secret",
        "default-password",
        "my-secret-token",
        # Ordinary words inside a real password do not make it a placeholder.
        "yourS3cretPassw0rd!",
        "Example7Horse9Battery",
        "mysample4Fq9Zt",
        "",
    ],
)
def test_real_looking_values_are_not_placeholders(value: str) -> None:
    assert not looks_like_placeholder(value)


def test_a_placeholder_password_is_not_a_hardcoded_credential(kb: KnowledgeBase) -> None:
    source = 'resource "aws_db_instance" "db" {\n  password = "REPLACE ME"\n}\n'
    assert "hardcoded_credential" not in _rule_names(kb, source)


def test_entropy_is_not_measured_on_a_module_source(kb: KnowledgeBase) -> None:
    source = (
        'module "network" {\n'
        '  source = "git::ssh://git@github.com/acme-corp/terraform-modules.git//network?ref=9f2c7b1e4a"\n'
        "}\n"
    )
    assert "credential_value_entropy" not in _rule_names(kb, source)


def test_entropy_is_still_measured_under_a_secret_like_name(kb: KnowledgeBase) -> None:
    source = (
        'resource "aws_ssm_parameter" "p" {\n'
        '  license_key = "x8Qz!Lm2#Vp9@Rt4$Wn7%Yb1^Hd6&Kf3*Gs5"\n'
        "}\n"
    )
    assert "credential_value_entropy" in _rule_names(kb, source)


def test_a_deny_statement_grants_nothing(kb: KnowledgeBase) -> None:
    source = """resource "aws_iam_policy" "guardrail" {
  name = "guardrail"
  policy = jsonencode({
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*", Principal = "*" }]
  })
}
"""
    assert _findings(kb, source, "iam_wildcard") == []


def test_a_condition_narrows_only_its_own_statement(kb: KnowledgeBase) -> None:
    source = """resource "aws_s3_bucket_policy" "site" {
  bucket = "acme-site"
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Principal = "*", Action = "s3:GetObject",
        Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-1" } } },
      { Effect = "Allow", Principal = "*", Action = "s3:ListBucket" },
    ]
  })
}
"""
    findings = _findings(kb, source, "iam_wildcard")
    assert [f.line for f in findings] == [7], "the finding points at the unconditional statement"


def test_a_policy_built_from_variables_is_still_read_as_text(kb: KnowledgeBase) -> None:
    source = """resource "aws_iam_policy" "built" {
  name = "built"
  policy = jsonencode({
    Statement = [{ Effect = var.effect, Action = "*", Resource = "*" }]
  })
}
"""
    assert policy_statements("policy = jsonencode({ Effect = var.effect })") is None
    assert len(_findings(kb, source, "iam_wildcard")) == 1


def test_a_deny_policy_document_with_a_wildcard_principal_is_a_guardrail(
    kb: KnowledgeBase,
) -> None:
    source = """data "aws_iam_policy_document" "deny_http" {
  statement {
    effect  = "Deny"
    actions = ["s3:*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
"""
    assert "iam_document_wildcard_principal" not in _rule_names(kb, source)


# --- network ACLs ---------------------------------------------------------


def test_a_network_acl_that_allows_everyone_is_still_reported(kb: KnowledgeBase) -> None:
    source = """resource "aws_network_acl_rule" "open" {
  network_acl_id = "acl-0123456789abcdef0"
  rule_number    = 100
  protocol       = "-1"
  rule_action    = "%s"
  cidr_block     = "0.0.0.0/0"
}
"""
    assert "open_cidr" in _rule_names(kb, source % "allow")
    assert "open_cidr" not in _rule_names(kb, source % "deny")


# --- counting instances ---------------------------------------------------

CONDITIONAL_ADDRESS = """variable "create" { type = bool }

resource "aws_eip" "nat" {
  count  = var.create ? 1 : 0
  domain = "vpc"
}

resource "aws_eip_association" "nat" {
  %s
  allocation_id = aws_eip.nat[0].id
  instance_id   = "i-0123456789abcdef0"
}
"""


@pytest.mark.parametrize(
    "repetition",
    [
        "count = length(aws_eip.nat)",
        "count = length(aws_eip.nat[*].id)",
        "count = length(aws_eip.nat.*.id)",
        "count = length(aws_eip.nat) > 0 ? 1 : 0",
        "for_each = { for index, address in aws_eip.nat : index => address }",
    ],
)
def test_a_block_repeated_over_the_instances_of_another_is_valid(
    kb: KnowledgeBase, repetition: str
) -> None:
    """Terraform plans each of these, with `create` true or false."""
    rules = _rule_names(kb, CONDITIONAL_ADDRESS % repetition)
    assert "unknown_count_expression" not in rules
    assert "unsafe_zero_index_on_conditional" not in rules


@pytest.mark.parametrize("repetition", ["", "count = length(aws_eip.nat) == 0 ? 1 : 0"])
def test_a_read_that_does_not_depend_on_the_instances_is_still_reported(
    kb: KnowledgeBase, repetition: str
) -> None:
    assert "unsafe_zero_index_on_conditional" in _rule_names(kb, CONDITIONAL_ADDRESS % repetition)


def test_a_count_read_from_an_attribute_is_still_unknown(kb: KnowledgeBase) -> None:
    source = CONDITIONAL_ADDRESS % "count = length(aws_eip.nat[0].id) > 0 ? 1 : 0"
    assert "unknown_count_expression" in _rule_names(kb, source)


GUARDED_BY_DYNAMIC = """variable "create" { type = bool }
variable "anywhere" { type = bool }

resource "aws_iam_role" "intermediate" {
  count              = var.create && var.anywhere ? 1 : 0
  name               = "intermediate"
  assume_role_policy = "{}"
}

data "aws_iam_policy_document" "assume" {
  count = var.create ? 1 : 0
  dynamic "statement" {
    for_each = %s
    content {
      actions = ["sts:AssumeRole"]
      principals {
        type        = "AWS"
        identifiers = [aws_iam_role.intermediate[0].arn]
      }
    }
  }
}
"""


@pytest.mark.parametrize(
    ("repetition", "reported"),
    [
        ("var.anywhere ? [1] : []", False),
        ("!var.anywhere ? [] : [1]", False),
        ("var.anywhere ? [] : [1]", True),
        ("[1]", True),
    ],
)
def test_a_dynamic_block_guards_what_it_reads(
    kb: KnowledgeBase, repetition: str, reported: bool
) -> None:
    rules = _rule_names(kb, GUARDED_BY_DYNAMIC % repetition)
    assert ("unsafe_zero_index_on_conditional" in rules) is reported


@pytest.mark.parametrize(
    ("value", "reported"),
    [
        ("var.create ? aws_eip.nat[0].id : null", False),
        ('var.other ? "x" : (var.create ? aws_eip.nat[0].id : null)', False),
        ('var.other ? "x" : aws_eip.nat[0].id', True),
    ],
)
def test_the_branch_of_a_conditional_guards_what_it_reads(
    kb: KnowledgeBase, value: str, reported: bool
) -> None:
    source = f"""variable "create" {{ type = bool }}
variable "other" {{ type = bool }}

resource "aws_eip" "nat" {{
  count  = var.create ? 1 : 0
  domain = "vpc"
}}

resource "aws_ssm_parameter" "address" {{
  name  = "address"
  type  = "String"
  value = {value}
}}
"""
    rules = _rule_names(kb, source)
    assert ("unsafe_zero_index_on_conditional" in rules) is reported


# --- provider versions ----------------------------------------------------

CONTAINER = """resource "azurerm_storage_container" "logs" {
  name                 = "logs"
  storage_account_name = "acmelogs"
}
"""
LOCK_FILE = """provider "registry.terraform.io/hashicorp/azurerm" {
  version = "3.117.0"
  hashes  = ["h1:abc="]
}
"""
PROVIDER_BLOCK = """provider "azurerm" {
  version = "=2.37.0"
  features {}
}
"""


@pytest.mark.parametrize(
    "files",
    [
        {"main.tf": CONTAINER, ".terraform.lock.hcl": LOCK_FILE},
        {"main.tf": PROVIDER_BLOCK + CONTAINER},
        {
            "modules/storage/main.tf": CONTAINER,
            "live/main.tf": 'module "storage" {\n  source = "../modules/storage"\n}\n',
            "live/.terraform.lock.hcl": LOCK_FILE,
        },
    ],
)
def test_the_version_in_use_is_read_wherever_it_is_written(
    kb: KnowledgeBase, tmp_path: Path, files: dict[str, str]
) -> None:
    for path, content in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(content)
    unchanged = [
        ChangedFile(path=path, head_content=content.encode(), base_content=content.encode())
        for path, content in files.items()
        if path.endswith(".tf")
    ]
    findings = run(unchanged, kb, default_rules(), RunOptions(repo_dir=str(tmp_path))).findings
    assert not {"unknown_attribute", "missing_required_argument"} & {
        finding.rule_name for finding in findings
    }
    mismatch = [f for f in findings if f.rule_name == "schema_version_mismatch"]
    assert [str(finding.severity) for finding in mismatch] == ["medium"]


@pytest.mark.parametrize("changes_the_version", [True, False])
def test_only_a_change_of_version_blocks(tmp_path: Path, changes_the_version: bool) -> None:
    """Pinning an old version in a pull request would otherwise switch the schema checks off."""

    def git(*arguments: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )

    git("init", "-b", "main")
    (tmp_path / "other.tf").write_text("")
    if not changes_the_version:
        (tmp_path / ".terraform.lock.hcl").write_text(LOCK_FILE)
    git("add", "-A")
    git("commit", "-m", "base")
    git("checkout", "-b", "change")
    (tmp_path / "main.tf").write_text(CONTAINER)
    (tmp_path / ".terraform.lock.hcl").write_text(LOCK_FILE)
    git("add", "-A")
    git("commit", "-m", "change")

    arguments = ["--repo-dir", str(tmp_path), "--base-ref", "main", "--head-ref", "change"]
    assert main(arguments) == (1 if changes_the_version else 0)


@pytest.mark.parametrize(
    ("constraint", "reported"), [("~> 4.60", False), ("~> 5.0", True), (">= 4.0", True)]
)
def test_an_argument_is_deprecated_from_the_version_that_deprecates_it(
    kb: KnowledgeBase, constraint: str, reported: bool
) -> None:
    source = f"""terraform {{
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "{constraint}"
    }}
  }}
}}

resource "aws_eip" "nat" {{
  vpc = true
}}
"""
    assert ("deprecated_attribute" in _rule_names(kb, source)) is reported


def test_a_secret_key_after_a_public_key_in_the_same_script_is_found(kb: KnowledgeBase) -> None:
    public_key = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDPT5lQZ0oN3mC8xVb1TqXw7sYkLrH2eUfJ9aGd"
    secret_key = "kR7vQ2mXz9LpT4wNc8Yb" + "J3hGd6FsA1eUoViK5+Zq"
    script = f"echo ssh-rsa {public_key} dev >> keys\\nexport AWS_KEY={secret_key}"
    source = 'resource "aws_instance" "web" {\n  user_data = "%s"\n}\n'

    assert "credential_value_aws_secret_key" in _rule_names(kb, source % script)
    without_secret = script.replace(secret_key, "none")
    assert "credential_value_aws_secret_key" not in _rule_names(kb, source % without_secret)


def test_every_action_on_a_resource_policy_is_not_called_administrator_access(
    kb: KnowledgeBase,
) -> None:
    source = """
resource "aws_s3_bucket_policy" "shared" {
  bucket = "orders"
  policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::210987654321:root" }
      Action    = "*"
      Resource  = "*"
    }]
  })
}
"""
    messages = [finding.message for finding in _findings(kb, source, "iam_wildcard")]
    assert len(messages) == 1
    assert "every action on the resource it is attached to" in messages[0]
