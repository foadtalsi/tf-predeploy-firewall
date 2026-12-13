"""Regression tests for the false positives found on an AI-written AWS configuration, and for
the cross-resource reading the AWS wiring rules depend on.

The rule behaviour itself (five positives and three near misses per rule) is measured by the
benchmark cases aws-api-constraints, aws-service-wiring and aws-access-scope.
"""

from __future__ import annotations

from pathlib import Path

from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding, Severity
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import load as load_schema

_KB = load_schema()


def _scan(files: dict[str, str], tmp_path: Path) -> list[Finding]:
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    changed = [
        ChangedFile(path=name, head_content=content.encode("utf-8"))
        for name, content in files.items()
    ]
    options = RunOptions(repo_dir=str(tmp_path))
    return run(changed, _KB, default_rules(), options).findings


def _by_rule(findings: list[Finding], rule_name: str) -> list[Finding]:
    return [finding for finding in findings if finding.rule_name == rule_name]


# --- false positives -----------------------------------------------------------


def test_final_snapshot_identifier_next_to_a_computed_skip_is_not_a_conflict(
    tmp_path: Path,
) -> None:
    findings = _scan(
        {
            "rds.tf": """
variable "environment" {}
locals {
  is_non_prod = var.environment != "prod"
}
resource "aws_db_instance" "this" {
  identifier                = "app"
  skip_final_snapshot       = local.is_non_prod
  final_snapshot_identifier = "app-final"
  storage_encrypted         = true
}
"""
        },
        tmp_path,
    )
    assert _by_rule(findings, "conflicting_arguments") == []


def test_waf_logging_without_resource_policy_is_fine_when_the_prefix_is_right(
    tmp_path: Path,
) -> None:
    findings = _scan(
        {
            "waf.tf": """
variable "name" {}
resource "aws_cloudwatch_log_group" "waf" {
  name = "aws-waf-logs-${var.name}"
}
resource "aws_wafv2_web_acl_logging_configuration" "waf" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/a/1"
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
}
"""
        },
        tmp_path,
    )
    assert _by_rule(findings, "waf_cw_logging_missing_resource_policy") == []


def test_waf_logging_to_a_log_group_without_the_prefix_is_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "waf.tf": """
resource "aws_cloudwatch_log_group" "waf" {
  name = "/aws/waf/app"
}
resource "aws_wafv2_web_acl_logging_configuration" "waf" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/a/1"
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
}
"""
        },
        tmp_path,
    )
    [finding] = _by_rule(findings, "waf_cw_logging_missing_resource_policy")
    assert '"/aws/waf/app"' in finding.message
    assert "aws-waf-logs-" in finding.message


def test_a_service_principal_with_an_interpolated_region_is_not_unverified(
    tmp_path: Path,
) -> None:
    findings = _scan(
        {
            "kms.tf": """
data "aws_region" "current" {}
locals {
  region = data.aws_region.current.name
}
data "aws_iam_policy_document" "logs" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    actions   = ["kms:Decrypt"]
    resources = ["*"]
  }
}
"""
        },
        tmp_path,
    )
    assert _by_rule(findings, "unresolved_guard_value") == []


def test_missing_prevent_destroy_is_low_when_protection_is_set_per_environment(
    tmp_path: Path,
) -> None:
    findings = _scan(
        {
            "db.tf": """
variable "environment" {}
resource "aws_dynamodb_table" "orders" {
  name                        = "orders"
  hash_key                    = "id"
  billing_mode                = "PAY_PER_REQUEST"
  deletion_protection_enabled = var.environment == "prod"
  attribute {
    name = "id"
    type = "S"
  }
}
"""
        },
        tmp_path,
    )
    [finding] = _by_rule(findings, "missing_lifecycle")
    assert finding.severity == Severity.LOW
    assert "set per environment" in finding.message


def test_missing_prevent_destroy_on_queues_and_short_log_groups_is_low(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_sqs_queue" "jobs" {
  name = "jobs"
}
resource "aws_cloudwatch_log_group" "short" {
  name              = "/app/short"
  retention_in_days = 14
}
resource "aws_cloudwatch_log_group" "audit" {
  name              = "/app/audit"
  retention_in_days = 365
}
"""
        },
        tmp_path,
    )
    severities = {
        finding.resource: finding.severity for finding in _by_rule(findings, "missing_lifecycle")
    }
    assert severities == {
        "aws_sqs_queue.jobs": Severity.LOW,
        "aws_cloudwatch_log_group.short": Severity.LOW,
        "aws_cloudwatch_log_group.audit": Severity.MEDIUM,
    }


# --- references through locals -------------------------------------------------


_EVENTS_THROUGH_LOCALS = {
    "locals.tf": """
locals {
  event_rules = {
    order_created = {
      pattern    = { source = ["orders"] }
      target_arn = aws_sqs_queue.this["orders"].arn
    }
    daily_report = {
      schedule   = "cron(0 6 * * ? *)"
      target_arn = aws_lambda_function.report.arn
    }
  }
}
""",
    "main.tf": """
data "aws_iam_policy_document" "key" {
  statement {
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }
  statement {
    principals {
      type        = "Service"
      identifiers = ["sqs.amazonaws.com"]
    }
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = ["*"]
  }
}
resource "aws_kms_key" "data" {
  policy = data.aws_iam_policy_document.key.json
}
resource "aws_sqs_queue" "this" {
  for_each          = toset(["orders"])
  name              = each.key
  kms_master_key_id = aws_kms_key.data.arn
}
resource "aws_lambda_function" "report" {
  function_name = "report"
  role          = "arn:aws:iam::123456789012:role/report"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "report.zip"
}
resource "aws_cloudwatch_event_bus" "this" {
  name = "app"
}
resource "aws_cloudwatch_event_rule" "this" {
  for_each            = local.event_rules
  name                = each.key
  event_bus_name      = aws_cloudwatch_event_bus.this.name
  event_pattern       = try(jsonencode(each.value.pattern), null)
  schedule_expression = try(each.value.schedule, null)
}
resource "aws_cloudwatch_event_target" "this" {
  for_each       = local.event_rules
  rule           = aws_cloudwatch_event_rule.this[each.key].name
  event_bus_name = aws_cloudwatch_event_bus.this.name
  arn            = each.value.target_arn
}
""",
}


def test_event_targets_written_through_a_local_map_are_followed(tmp_path: Path) -> None:
    findings = _scan(_EVENTS_THROUGH_LOCALS, tmp_path)

    [key] = _by_rule(findings, "kms_key_policy_missing_service_principal")
    assert key.resource == "aws_sqs_queue.this"
    assert "events.amazonaws.com" in key.message

    [queue_policy] = _by_rule(findings, "queue_or_topic_policy_missing_publisher")
    assert queue_policy.resource == "aws_sqs_queue.this"

    [permission] = _by_rule(findings, "lambda_missing_invoke_permission")
    assert "aws_lambda_function.report" in permission.message

    [schedule] = _by_rule(findings, "eventbridge_schedule_on_custom_bus")
    assert "cron(0 6 * * ? *)" in schedule.message


def test_granting_the_service_clears_every_wiring_finding(tmp_path: Path) -> None:
    files = dict(_EVENTS_THROUGH_LOCALS)
    files["main.tf"] = (
        files["main.tf"]
        .replace(
            'identifiers = ["sqs.amazonaws.com"]',
            'identifiers = ["sqs.amazonaws.com", "events.amazonaws.com"]',
        )
        .replace("event_bus_name      = aws_cloudwatch_event_bus.this.name\n", "")
        .replace("event_bus_name = aws_cloudwatch_event_bus.this.name\n", "")
    )
    files["grants.tf"] = """
resource "aws_sqs_queue_policy" "this" {
  for_each  = aws_sqs_queue.this
  queue_url = each.value.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = each.value.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.this["order_created"].arn } }
    }]
  })
}
resource "aws_lambda_permission" "report" {
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.report.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.this["daily_report"].arn
}
"""
    findings = _scan(files, tmp_path)
    for rule_name in (
        "kms_key_policy_missing_service_principal",
        "queue_or_topic_policy_missing_publisher",
        "lambda_missing_invoke_permission",
        "eventbridge_schedule_on_custom_bus",
        "service_principal_without_source_condition",
    ):
        assert _by_rule(findings, rule_name) == [], rule_name
