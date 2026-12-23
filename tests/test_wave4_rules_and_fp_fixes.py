"""Regression tests for Wave 4 rules and false-positive fixes."""

from __future__ import annotations

from pathlib import Path

from tfpdf.diff import ChangedFile
from tfpdf.rules import default_rules, run
from tfpdf.schema import load as load_schema

_KB = load_schema()


def _scan_files(files: dict[str, str], tmp_path: Path):
    del tmp_path
    changed = [
        ChangedFile(path=rel, head_content=content.encode("utf-8"))
        for rel, content in files.items()
    ]
    return run(changed, _KB, default_rules()).findings


# --- False-positive fixes --------------------------------------------------


def test_conflicting_arguments_ignores_complementary_null_ternary(tmp_path: Path) -> None:
    findings = _scan_files(
        {
            "main.tf": """
resource "aws_rds_cluster" "this" {
  cluster_identifier          = "app"
  manage_master_user_password = var.master_password == null ? true : null
  master_password             = var.master_password
}
"""
        },
        tmp_path,
    )
    assert not any(f.rule_name == "conflicting_arguments" for f in findings)


def test_unsafe_zero_index_allows_matching_for_each_and_dynamic_and_catches_mismatch(
    tmp_path: Path,
) -> None:
    findings = _scan_files(
        {
            "main.tf": """
resource "aws_iam_role" "workload" {
  count = local.create_workload_role ? 1 : 0
  name  = "w"
}
resource "aws_iam_role_policy_attachment" "ok_for_each" {
  for_each   = local.create_workload_role ? toset(var.arns) : toset([])
  role       = aws_iam_role.workload[0].name
  policy_arn = each.value
}
resource "aws_iam_role" "fargate" {
  count = length(var.fargate_profiles) > 0 ? 1 : 0
  name  = "fg"
}
resource "aws_eks_fargate_profile" "ok_len" {
  for_each               = var.fargate_profiles
  pod_execution_role_arn = aws_iam_role.fargate[0].arn
}
resource "aws_msk_configuration" "this" {
  count = length(var.server_properties) > 0 ? 1 : 0
  name  = "cfg"
}
resource "aws_msk_cluster" "ok_dynamic" {
  cluster_name = "m"
  dynamic "configuration_info" {
    for_each = length(var.server_properties) > 0 ? [true] : []
    content {
      arn      = aws_msk_configuration.this[0].arn
      revision = aws_msk_configuration.this[0].latest_revision
    }
  }
}
resource "aws_ec2_transit_gateway" "this" {
  count = var.create ? 1 : 0
}
resource "aws_ram_resource_association" "bad_mismatched_count" {
  count        = var.share_resource ? 1 : 0
  resource_arn = aws_ec2_transit_gateway.this[0].arn
}
"""
        },
        tmp_path,
    )
    hits = [f for f in findings if f.rule_name == "unsafe_zero_index_on_conditional"]
    assert len(hits) == 1
    assert hits[0].resource == "aws_ram_resource_association.bad_mismatched_count"


def test_s3_kms_bucket_key_allows_dynamic_expression(tmp_path: Path) -> None:
    findings = _scan_files(
        {
            "main.tf": """
resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = var.kms_key_arn == null ? "AES256" : "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = var.kms_key_arn != null
  }
}
"""
        },
        tmp_path,
    )
    assert not any(f.rule_name == "s3_kms_missing_bucket_key" for f in findings)


def test_subnet_route_table_association_recognizes_for_each(tmp_path: Path) -> None:
    findings = _scan_files(
        {
            "main.tf": """
resource "aws_subnet" "private" {
  for_each = local.private_subnets
  vpc_id   = aws_vpc.this.id
}
resource "aws_route_table" "private" {
  for_each = aws_subnet.private
  vpc_id   = aws_vpc.this.id
}
resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private[each.key].id
}
"""
        },
        tmp_path,
    )
    assert not any(f.rule_name == "subnet_missing_route_table_association" for f in findings)


def test_unresolved_guard_skips_arn_template_identifiers(tmp_path: Path) -> None:
    findings = _scan_files(
        {
            "main.tf": """
data "aws_iam_policy_document" "access" {
  statement {
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["es:*"]
    resources = ["*"]
  }
}
"""
        },
        tmp_path,
    )
    assert not any(f.rule_name == "unresolved_guard_value" for f in findings)


# --- New Wave 4 high-signal rules ------------------------------------------


def test_wave4_deprecated_and_invalid_enum_and_exported_attrs(tmp_path: Path) -> None:
    findings = _scan_files(
        {
            "variables.tf": """
variable "deletion_protection" {
  type    = bool
  default = true
}
variable "mtu" {
  type    = number
  default = 8500
}
variable "projects" {
  type = map(object({
    cache_type = optional(string, "LOCAL")
  }))
}
""",
            "main.tf": """
resource "aws_redshift_cluster" "this" {
  cluster_identifier           = "dw"
  performance_insights_enabled = true
  dynamic "logging" {
    for_each = [true]
    content {
      enable = true
    }
  }
}
resource "aws_kinesis_stream" "this" {
  name                   = "s"
  retention_period_hours = 24
}
resource "aws_eks_access_entry" "node" {
  cluster_name  = "c"
  principal_arn = "arn:aws:iam::123456789012:role/n"
  type          = "EC2_NODE"
}
resource "aws_cognito_user_pool" "this" {
  name                = "p"
  deletion_protection = var.deletion_protection
}
resource "aws_dx_private_virtual_interface" "this" {
  name = "vif"
  mtu  = var.mtu
}
resource "aws_msk_cluster" "this" {
  cluster_name = "m"
  encryption_info {
    encryption_in_transit {
      client_broker = "TLS"
      tls           = true
    }
  }
}
resource "aws_codebuild_project" "this" {
  for_each = var.projects
  name     = each.key
  cache {
    type = each.value.cache_type
  }
}
""",
            "outputs.tf": """
output "custom_domain_target" {
  value = aws_apigatewayv2_domain_name.this[0].domain_name_configuration[0].target
}
output "subs" {
  value = { for k, s in aws_securityhub_standards_subscription.this : k => s.arn }
}
output "prom" {
  value = { for k, n in aws_prometheus_rule_group_namespace.this : k => n.arn }
}
""",
        },
        tmp_path,
    )
    by_rule = [f.rule_name for f in findings]
    assert by_rule.count("deprecated_attribute") == 3
    assert by_rule.count("invalid_aws_enum_or_type") == 5
    assert by_rule.count("hallucinated_exported_attribute") == 3


def test_wave4_logic_cross_resource_and_iam_rules(tmp_path: Path) -> None:
    findings = _scan_files(
        {
            "main.tf": """
locals {
  dx_gateway_id = var.create_gateway ? aws_dx_gateway.this[0].id : var.dx_gateway_id
}
resource "aws_dx_gateway" "this" {
  count = var.create_gateway ? 1 : 0
  name  = "dx"
}
resource "aws_dx_gateway_association" "this" {
  count         = local.dx_gateway_id == null ? 0 : 1
  dx_gateway_id = local.dx_gateway_id
}
resource "aws_autoscaling_group" "this" {
  name     = var.name
  min_size = 1
  max_size = 2
  lifecycle {
    create_before_destroy = true
  }
}
data "aws_vpc_endpoint_service" "gw" {
  service = "s3"
}
resource "aws_apigatewayv2_api" "this" {
  name          = "api"
  protocol_type = "HTTP"
}
resource "aws_wafv2_web_acl_association" "this" {
  resource_arn = aws_apigatewayv2_stage.this.arn
  web_acl_arn  = var.waf_arn
}
resource "aws_s3_bucket_replication_configuration" "this" {
  bucket = "src"
  role   = "arn:aws:iam::123456789012:role/r"
  rule {
    id     = "r1"
    status = "Enabled"
    destination {
      bucket = "arn:aws:s3:::dst"
      encryption_configuration {
        replica_kms_key_id = var.dst_kms
      }
    }
  }
}
resource "aws_cloudwatch_log_group" "this" {
  name = "waf-logs"
}
resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/a/1"
  log_destination_configs = [aws_cloudwatch_log_group.this.arn]
}
locals {
  permission_sets = {
    break_glass = jsonencode({
      Statement = [{
        Effect = "Deny"
        Action = "*"
        Condition = {
          BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" }
        }
      }]
    })
  }
  scp = jsonencode({
    Statement = [{
      Effect = "Deny"
      Condition = {
        StringEquals = { "s3:PublicAccessBlockConfiguration.BlockPublicAcls" = "false" }
      }
    }]
  })
}
""",
            "outputs.tf": """
output "registry_id" {
  value = one(values({ for k, r in aws_ecr_repository.this : k => r.registry_id }))
}
""",
        },
        tmp_path,
    )
    rules = {f.rule_name for f in findings}
    assert "unknown_count_expression" in rules
    assert "static_name_with_create_before_destroy" in rules
    assert "vpc_endpoint_service_missing_type" in rules
    assert "unsupported_resource_association" in rules
    assert "s3_replication_missing_kms_criteria" in rules
    assert "waf_cw_logging_missing_resource_policy" in rules
    assert "one_on_for_each_map_without_distinct" in rules
    assert "hallucinated_iam_condition_or_sso_lockout" in rules
