"""Regression tests for audit findings F1 through F8 (docs/audit-scanner-2026-12.md)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.diff import git as git_diff
from tfpdf.report.finding import Category, Severity
from tfpdf.rules import default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def test_f1_dynamic_object_key_still_scans_static_siblings_and_emits_note(
    kb: KnowledgeBase,
) -> None:
    source = b"""resource "aws_db_instance" "db" {
  settings = {
    (var.k)  = "x"
    password = "hunter2SECRET-prod-99"
  }
}
"""
    result = run([ChangedFile(path="db.tf", head_content=source)], kb, default_rules())
    rules_hit = {f.rule_name for f in result.findings}
    assert "hardcoded_credential" in rules_hit
    assert any("partially analysed" in note for note in result.notes)


def test_f2_name_value_credential_pair_in_ecs_and_kubernetes(kb: KnowledgeBase) -> None:
    source = b"""resource "aws_ecs_task_definition" "app" {
  family = "app"
  environment = [
    { name = "DB_PASSWORD", value = "hunter2-SuperSecret-123" },
    { name = "LOG_LEVEL", value = "info" }
  ]
}

resource "kubernetes_deployment" "web" {
  spec {
    template {
      spec {
        container {
          env {
            name  = "API_TOKEN"
            value = "tok_live_SuperSecret98765"
          }
        }
      }
    }
  }
}
"""
    result = run([ChangedFile(path="app.tf", head_content=source)], kb, default_rules())
    pair_findings = [f for f in result.findings if f.rule_name == "hardcoded_credential"]
    assert len(pair_findings) == 2
    assert all(f.severity is Severity.CRITICAL for f in pair_findings)


def test_f3_jsonencode_yamlencode_jsondecode_and_templatefile_secrets(kb: KnowledgeBase) -> None:
    source = b"""resource "aws_ecs_task_definition" "svc" {
  family = "svc"
  container_definitions = jsonencode([
    {
      name = "app"
      environment = [
        { name = "DB_PASSWORD", value = "hunter2-SuperSecret-123" }
      ]
    }
  ])
}

resource "aws_ssm_parameter" "cfg" {
  name  = "/app/cfg"
  type  = "String"
  value = templatefile("tpl.json", {
    db_password = "hunter2-TemplateSecret-99"
  })
}

resource "aws_ssm_parameter" "decoded" {
  name  = "/app/decoded"
  type  = "String"
  value = jsondecode("{\\"api_token\\": \\"tok_live_JsonDecode98765\\"}")
}
"""
    result = run([ChangedFile(path="funcs.tf", head_content=source)], kb, default_rules())
    resources_hit = {f.resource for f in result.findings if f.category is Category.TUTORIAL_PATTERN}
    assert "aws_ecs_task_definition.svc" in resources_hit
    assert "aws_ssm_parameter.cfg" in resources_hit
    assert "aws_ssm_parameter.decoded" in resources_hit


def test_f4_iam_wildcard_detects_nested_inline_policy(kb: KnowledgeBase) -> None:
    source = b"""resource "aws_iam_role" "r" {
  name = "app"
  inline_policy {
    name = "admin"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }]
    })
  }
}
"""
    result = run([ChangedFile(path="iam.tf", head_content=source)], kb, default_rules())
    iam_findings = [f for f in result.findings if f.category is Category.PERMISSIVE_IAM]
    assert iam_findings
    assert iam_findings[0].resource == "aws_iam_role.r"


def test_f5_version_pinning_ignores_comments_and_source_strings(kb: KnowledgeBase) -> None:
    source = b"""# required_providers { aws = { version = "~> 9.0" } }
terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    } # version
    custom = {
      source = "hashicorp/aws-version"
    }
    pinned = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}
"""
    result = run([ChangedFile(path="versions.tf", head_content=source)], kb, default_rules())
    unpinned = {f.resource for f in result.findings if f.category is Category.UNPINNED_VERSION}
    assert unpinned == {"provider.aws", "provider.custom"}


def test_f6_inline_ignore_cannot_suppress_unparsable_file(kb: KnowledgeBase) -> None:
    source = b"""resource "aws_s3_bucket" "b" {
# tf-firewall-ignore: all
  this is not valid hcl !!!
}
"""
    result = run([ChangedFile(path="broken.tf", head_content=source)], kb, default_rules())
    incomplete_findings = [f for f in result.findings if f.category is Category.INCOMPLETE_ANALYSIS]
    assert incomplete_findings, "unparsable_file must not be silenced by inline ignore"


def test_f7_unresolved_prevent_destroy_does_not_emit_duplicate_autofix(kb: KnowledgeBase) -> None:
    source = b"""resource "aws_db_instance" "prod" {
  identifier = "prod"
  lifecycle {
    prevent_destroy = var.protect
  }
}
"""
    result = run([ChangedFile(path="rds.tf", head_content=source)], kb, default_rules())
    lifecycle_findings = [f for f in result.findings if f.rule_name == "missing_lifecycle"]
    assert lifecycle_findings == []


def test_f8_oversized_file_is_refused_without_reading_into_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(git_diff, "MAX_FILE_BYTES", 64)
    big = tmp_path / "big.tf"
    big.write_bytes(b"a" * 200)
    content, reason = git_diff.read_worktree_file(tmp_path, "big.tf")
    assert content is None
    assert "limit" in reason

    files = git_diff.all_terraform_files(str(tmp_path))
    assert len(files) == 1
    assert files[0].read_error != ""
