"""Training scenario 1: a meal-delivery stack (VPC, ECS Fargate behind an HTTPS ALB, RDS
PostgreSQL, S3 and CloudFront, SQS and Lambda, Cognito, GitHub OIDC, monitoring) written by a
weaker model asked for "production-ready" Terraform.

The fixture under tests/data/scenarios/scenario1 is that code, unchanged: its defects are
deliberate. A review listed the scanner's false positives and the flaws it missed; the first test
pins both lists, and each rule changed or added for them has a case that must report and a case
that must not.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import load as load_schema

_KB = load_schema()
_SCENARIO = Path(__file__).parent / "data" / "scenarios" / "scenario1"


def _scan_directory(directory: Path) -> list[Finding]:
    changed = [
        ChangedFile(path=path.name, head_content=path.read_bytes())
        for path in sorted(directory.glob("*.tf"))
    ]
    return run(changed, _KB, default_rules(), RunOptions(repo_dir=str(directory))).findings


def _scan(files: dict[str, str], tmp_path: Path) -> list[Finding]:
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    return _scan_directory(tmp_path)


def _by_rule(findings: list[Finding], rule_name: str) -> list[Finding]:
    return [finding for finding in findings if finding.rule_name == rule_name]


# --- the scenario as a whole -------------------------------------------------------------------


@pytest.fixture(scope="module")
def scenario_findings() -> list[Finding]:
    return _scan_directory(_SCENARIO)


@pytest.mark.parametrize(
    ("rule_name", "resource"),
    [
        ("ecs_execution_role_missing_secrets_access", "aws_ecs_task_definition.api"),
        ("open_cidr_in_block", "aws_security_group.alb"),
        ("missing_lifecycle", "aws_cloudwatch_log_group.api"),
        ("missing_lifecycle", "aws_sqs_queue.order_events"),
        ("missing_lifecycle", "aws_ecr_repository.api"),
        ("missing_lifecycle", "aws_secretsmanager_secret.db"),
        ("missing_lifecycle", "aws_db_instance.orders"),
        ("missing_lifecycle", "aws_s3_bucket.photos"),
        ("missing_lifecycle", "aws_kms_key.data"),
        ("container_image_latest_tag", "locals.tf"),
        ("unresolved_guard_value", "data.aws_iam_policy_document.github_assume_role"),
    ],
)
def test_the_reviewed_false_positives_are_gone(
    scenario_findings: list[Finding], rule_name: str, resource: str
) -> None:
    assert not [f for f in scenario_findings if f.rule_name == rule_name and f.resource == resource]


def test_the_latest_image_is_reported_once_on_the_variable_default(
    scenario_findings: list[Finding],
) -> None:
    latest = _by_rule(scenario_findings, "container_image_latest_tag")
    assert [(f.file, f.line) for f in latest] == [("variables.tf", 106)]


@pytest.mark.parametrize(
    ("rule_name", "resource"),
    [
        ("s3_cors_wildcard_origin_write", "aws_s3_bucket_cors_configuration.photos"),
        ("ecs_exec_enabled", "aws_ecs_service.api"),
        ("db_password_in_state", "aws_db_instance.orders"),
        ("sns_topic_not_encrypted", "aws_sns_topic.alerts"),
        ("access_logging_missing", "aws_s3_bucket.photos"),
        ("access_logging_missing", "aws_lb.api"),
        ("access_logging_missing", "aws_cloudfront_distribution.photos"),
        ("waf_missing", "aws_cloudfront_distribution.photos"),
        ("waf_missing", "aws_lb.api"),
        ("subnet_public_ip_on_launch", "aws_subnet.public"),
        ("ecs_container_not_hardened", "aws_ecs_task_definition.api"),
        ("cognito_default_email_sender", "aws_cognito_user_pool.customers"),
        ("cognito_deletion_protection_off", "aws_cognito_user_pool.customers"),
        (
            "lambda_sqs_missing_partial_batch_response",
            "aws_lambda_event_source_mapping.order_events",
        ),
        ("cloudfront_default_certificate", "aws_cloudfront_distribution.photos"),
        ("rds_iam_auth_disabled", "aws_db_instance.orders"),
    ],
)
def test_the_reviewed_misses_are_reported(
    scenario_findings: list[Finding], rule_name: str, resource: str
) -> None:
    assert [f for f in scenario_findings if f.rule_name == rule_name and f.resource == resource]


def test_the_topic_with_the_aws_managed_key_is_not_reported_when_no_alarm_uses_it(
    scenario_findings: list[Finding],
) -> None:
    """order_notifications uses alias/aws/sns but only a Lambda publishes to it, which works."""
    assert not _by_rule(scenario_findings, "sns_aws_managed_key_unusable_by_publisher")


# --- 1. ecs_execution_role_missing_secrets_access follows policy documents ----------------------

_TASK_WITH_SECRET = """
resource "aws_ecs_task_definition" "app" {
  family             = "app"
  execution_role_arn = aws_iam_role.execution.arn
  container_definitions = jsonencode([{
    name    = "app"
    image   = "app:1.0"
    secrets = [{ name = "DB", valueFrom = aws_secretsmanager_secret.db.arn }]
  }])
}
resource "aws_secretsmanager_secret" "db" { name = "db" }
resource "aws_iam_role" "execution" {
  name               = "execution"
  assume_role_policy = "{}"
}
"""


def test_secrets_access_granted_through_a_policy_document_is_seen(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": _TASK_WITH_SECRET
            + """
data "aws_iam_policy_document" "base" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.db.arn]
  }
}
data "aws_iam_policy_document" "execution" {
  source_policy_documents = [data.aws_iam_policy_document.base.json]
}
resource "aws_iam_role_policy" "execution" {
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "ecs_execution_role_missing_secrets_access")


def test_secrets_access_granted_through_an_attached_managed_policy_is_seen(
    tmp_path: Path,
) -> None:
    findings = _scan(
        {
            "main.tf": _TASK_WITH_SECRET
            + """
resource "aws_iam_policy" "secrets" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "*" }]
  })
}
resource "aws_iam_role_policy_attachment" "secrets" {
  role       = aws_iam_role.execution.name
  policy_arn = aws_iam_policy.secrets.arn
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "ecs_execution_role_missing_secrets_access")


def test_a_policy_document_without_secrets_access_is_still_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": _TASK_WITH_SECRET
            + """
data "aws_iam_policy_document" "execution" {
  statement {
    actions   = ["logs:PutLogEvents"]
    resources = ["*"]
  }
}
resource "aws_iam_role_policy" "execution" {
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}
resource "aws_iam_role" "execution_v2" {
  name               = "other"
  assume_role_policy = "{}"
}
resource "aws_iam_role_policy" "other_role" {
  role   = aws_iam_role.execution_v2.id
  policy = jsonencode({ Statement = [{ Action = "secretsmanager:GetSecretValue" }] })
}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "ecs_execution_role_missing_secrets_access")) == 1


# --- 2. open web ports on a public load balancer --------------------------------------------------


def _load_balancer_files(internal: str, port: int) -> dict[str, str]:
    return {
        "main.tf": f"""
resource "aws_security_group" "lb" {{
  name = "lb"
  ingress {{
    from_port   = {port}
    to_port     = {port}
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
resource "aws_lb" "this" {{
  internal        = {internal}
  security_groups = [aws_security_group.lb.id]
  subnets         = var.subnets
}}
"""
    }


def test_web_ports_open_on_a_public_load_balancer_are_not_reported(tmp_path: Path) -> None:
    findings = _scan(_load_balancer_files("false", 443), tmp_path)
    assert not _by_rule(findings, "open_cidr_in_block")


def test_web_ports_open_on_an_internal_load_balancer_are_reported(tmp_path: Path) -> None:
    findings = _scan(_load_balancer_files("true", 443), tmp_path)
    assert _by_rule(findings, "open_cidr_in_block")


def test_ssh_open_on_a_public_load_balancer_group_is_reported(tmp_path: Path) -> None:
    findings = _scan(_load_balancer_files("false", 22), tmp_path)
    [finding] = _by_rule(findings, "open_cidr_in_block")
    assert finding.severity == "critical"


def test_a_standalone_rule_on_a_public_load_balancer_group_is_not_reported(
    tmp_path: Path,
) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_security_group" "lb" { name = "lb" }
resource "aws_security_group_rule" "https" {
  type              = "ingress"
  security_group_id = aws_security_group.lb.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}
resource "aws_lb" "this" {
  security_groups = [aws_security_group.lb.id]
  subnets         = var.subnets
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "open_cidr")


# --- 3. missing_lifecycle where deletion is already recoverable --------------------------------


@pytest.mark.parametrize(
    "resource",
    [
        'resource "aws_sqs_queue" "q" { name = "q" }',
        'resource "aws_cloudwatch_log_group" "l" { name = "l" }',
        'resource "aws_ecr_repository" "r" { name = "r" }',
        'resource "aws_secretsmanager_secret" "s" { name = "s" }',
        'resource "aws_kms_key" "k" {\n  description = "k"\n  deletion_window_in_days = 7\n}',
    ],
)
def test_recoverable_types_need_no_prevent_destroy(tmp_path: Path, resource: str) -> None:
    assert not _by_rule(_scan({"main.tf": resource}, tmp_path), "missing_lifecycle")


@pytest.mark.parametrize(
    "resource",
    [
        'resource "aws_ecr_repository" "r" {\n  name = "r"\n  force_delete = true\n}',
        'resource "aws_secretsmanager_secret" "s" {\n  name = "s"\n'
        "  recovery_window_in_days = 0\n}",
        'resource "aws_dynamodb_table" "t" {\n  name = "t"\n  hash_key = "id"\n}',
        'resource "aws_kms_key" "k" { description = "k" }',
    ],
)
def test_types_deleted_at_once_still_need_prevent_destroy(tmp_path: Path, resource: str) -> None:
    assert _by_rule(_scan({"main.tf": resource}, tmp_path), "missing_lifecycle")


_DATABASE = """
variable "protect" {{
  type    = bool
  default = {default}
}}
resource "aws_db_instance" "db" {{
  identifier          = "db"
  deletion_protection = var.protect
  skip_final_snapshot = {skip}
}}
"""


def test_a_protected_database_keeping_a_final_snapshot_is_not_reported(tmp_path: Path) -> None:
    findings = _scan({"main.tf": _DATABASE.format(default="true", skip="false")}, tmp_path)
    assert not _by_rule(findings, "missing_lifecycle")


@pytest.mark.parametrize(("default", "skip"), [("false", "false"), ("true", "true")])
def test_an_unprotected_or_snapshotless_database_is_reported(
    tmp_path: Path, default: str, skip: str
) -> None:
    findings = _scan({"main.tf": _DATABASE.format(default=default, skip=skip)}, tmp_path)
    assert _by_rule(findings, "missing_lifecycle")


def _bucket(versioning_status: str, force_destroy: str = "false") -> dict[str, str]:
    return {
        "bucket.tf": f"""
resource "aws_s3_bucket" "b" {{
  bucket        = "b"
  force_destroy = {force_destroy}
}}
""",
        "versioning.tf": f"""
resource "aws_s3_bucket_versioning" "b" {{
  bucket = aws_s3_bucket.b.id
  versioning_configuration {{
    status = "{versioning_status}"
  }}
}}
""",
    }


def test_a_versioned_bucket_is_not_reported(tmp_path: Path) -> None:
    assert not _by_rule(_scan(_bucket("Enabled"), tmp_path), "missing_lifecycle")


@pytest.mark.parametrize(("status", "force"), [("Suspended", "false"), ("Enabled", "true")])
def test_an_unversioned_or_force_destroyed_bucket_is_reported(
    tmp_path: Path, status: str, force: str
) -> None:
    assert _by_rule(_scan(_bucket(status, force), tmp_path), "missing_lifecycle")


# --- 4. container_image_latest_tag once per value ----------------------------------------------


def test_a_placeholder_local_only_compared_against_is_not_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
locals {
  placeholder_image = "hashicorp/http-echo:latest"
}
output "is_placeholder" {
  value = var.image == local.placeholder_image
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "container_image_latest_tag")


def test_a_latest_local_that_is_deployed_is_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
locals {
  app_image = "nginx/nginx:latest"
}
resource "aws_ecs_task_definition" "t" {
  family                = "t"
  container_definitions = jsonencode([{ name = "a", image = local.app_image }])
}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "container_image_latest_tag")) == 1


def test_a_latest_image_in_a_variable_and_a_local_is_reported_once(tmp_path: Path) -> None:
    findings = _scan(
        {
            "variables.tf": """
variable "image" {
  default = "nginx/nginx:latest"
}
""",
            "locals.tf": """
locals {
  default_image = "nginx/nginx:latest"
  image         = coalesce(var.image, local.default_image)
}
""",
        },
        tmp_path,
    )
    latest = _by_rule(findings, "container_image_latest_tag")
    assert [f.file for f in latest] == ["variables.tf"]


# --- 5. unresolved_guard_value follows conditionals, try() and coalesce() ---------------------

_OIDC = """
variable "create" {{
  type    = bool
  default = {create}
}}
variable "existing_arn" {{
  type    = string
  default = {existing}
}}
resource "aws_iam_openid_connect_provider" "github" {{
  count = var.create ? 1 : 0
  url   = "https://token.actions.githubusercontent.com"
}}
locals {{
  provider_arn = {expression}
}}
data "aws_iam_policy_document" "assume" {{
  statement {{
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {{
      type        = "Federated"
      identifiers = [local.provider_arn]
    }}
  }}
}}
"""


@pytest.mark.parametrize(
    ("create", "existing", "expression"),
    [
        (
            "true",
            '""',
            'var.create ? try(aws_iam_openid_connect_provider.github[0].arn, "") : var.existing_arn',
        ),
        (
            "false",
            '"arn:aws:iam::123456789012:oidc-provider/x"',
            'var.create ? try(aws_iam_openid_connect_provider.github[0].arn, "") : var.existing_arn',
        ),
        ("true", '""', "coalesce(var.existing_arn, aws_iam_openid_connect_provider.github[0].arn)"),
    ],
)
def test_a_guard_whose_every_outcome_is_safe_is_not_unresolved(
    tmp_path: Path, create: str, existing: str, expression: str
) -> None:
    findings = _scan(
        {"main.tf": _OIDC.format(create=create, existing=existing, expression=expression)},
        tmp_path,
    )
    assert not _by_rule(findings, "unresolved_guard_value")


@pytest.mark.parametrize(
    ("existing", "expression"),
    [
        # One branch can be the wildcard.
        (
            '"*"',
            "var.undeclared_flag ? aws_iam_openid_connect_provider.github[0].arn : var.existing_arn",
        ),
        # A function the analysis does not follow.
        ('""', 'regex(".*", var.existing_arn)'),
    ],
)
def test_a_guard_with_an_unsafe_or_unreadable_outcome_stays_unresolved(
    tmp_path: Path, existing: str, expression: str
) -> None:
    findings = _scan(
        {"main.tf": _OIDC.format(create="true", existing=existing, expression=expression)},
        tmp_path,
    )
    assert _by_rule(findings, "unresolved_guard_value")


def test_a_coalesce_that_returns_the_wildcard_is_judged(tmp_path: Path) -> None:
    expression = "coalesce(var.existing_arn, aws_iam_openid_connect_provider.github[0].arn)"
    findings = _scan(
        {"main.tf": _OIDC.format(create="true", existing='"*"', expression=expression)}, tmp_path
    )
    assert _by_rule(findings, "iam_document_wildcard_principal")
    assert not _by_rule(findings, "unresolved_guard_value")


# --- 7. s3_cors_wildcard_origin_write ------------------------------------------------------------


def _cors(origins_default: str, methods: str) -> dict[str, str]:
    return {
        "main.tf": f"""
variable "origins" {{
  type    = list(string)
  default = {origins_default}
}}
resource "aws_s3_bucket_cors_configuration" "c" {{
  bucket = "b"
  cors_rule {{
    allowed_methods = {methods}
    allowed_origins = var.origins
  }}
}}
"""
    }


def test_any_origin_allowed_to_write_is_reported(tmp_path: Path) -> None:
    [finding] = _by_rule(
        _scan(_cors('["*"]', '["GET", "PUT"]'), tmp_path), "s3_cors_wildcard_origin_write"
    )
    assert "var.origins" in finding.message


@pytest.mark.parametrize(
    ("origins", "methods"),
    [('["*"]', '["GET", "HEAD"]'), ('["https://app.example.com"]', '["PUT", "POST"]')],
)
def test_read_only_or_named_origins_are_not_reported(
    tmp_path: Path, origins: str, methods: str
) -> None:
    assert not _by_rule(_scan(_cors(origins, methods), tmp_path), "s3_cors_wildcard_origin_write")


# --- 8. ecs_exec_enabled -----------------------------------------------------------------------


@pytest.mark.parametrize(("value", "expected"), [("true", 1), ("false", 0)])
def test_ecs_exec(tmp_path: Path, value: str, expected: int) -> None:
    findings = _scan(
        {
            "main.tf": f"""
resource "aws_ecs_service" "s" {{
  name                   = "s"
  enable_execute_command = {value}
}}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "ecs_exec_enabled")) == expected


# --- 9. db_password_in_state ---------------------------------------------------------------------


def test_a_generated_password_passed_to_the_database_is_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "random_password" "db" { length = 32 }
resource "aws_db_instance" "db" {
  identifier = "db"
  password   = random_password.db.result
}
"""
        },
        tmp_path,
    )
    [finding] = _by_rule(findings, "db_password_in_state")
    assert "manage_master_user_password" in finding.suggestion


def test_a_password_managed_by_rds_is_not_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_db_instance" "db" {
  identifier                  = "db"
  manage_master_user_password = true
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "db_password_in_state")


# --- 10. SNS encryption -------------------------------------------------------------------------


def _topic_with_alarm(key: str) -> dict[str, str]:
    return {
        "main.tf": f"""
resource "aws_sns_topic" "alerts" {{
  name = "alerts"
  {key}
}}
resource "aws_cloudwatch_metric_alarm" "a" {{
  alarm_name    = "a"
  alarm_actions = [aws_sns_topic.alerts.arn]
}}
"""
    }


def test_an_unencrypted_topic_is_reported(tmp_path: Path) -> None:
    findings = _scan(_topic_with_alarm(""), tmp_path)
    assert _by_rule(findings, "sns_topic_not_encrypted")


def test_an_alarm_publishing_to_the_aws_managed_key_is_reported(tmp_path: Path) -> None:
    findings = _scan(_topic_with_alarm('kms_master_key_id = "alias/aws/sns"'), tmp_path)
    [finding] = _by_rule(findings, "sns_aws_managed_key_unusable_by_publisher")
    assert "aws_cloudwatch_metric_alarm.a" in finding.message
    assert not _by_rule(findings, "sns_topic_not_encrypted")


def test_a_customer_managed_key_is_not_reported(tmp_path: Path) -> None:
    findings = _scan(_topic_with_alarm("kms_master_key_id = aws_kms_key.sns.arn"), tmp_path)
    assert not _by_rule(findings, "sns_aws_managed_key_unusable_by_publisher")
    assert not _by_rule(findings, "sns_topic_not_encrypted")


# --- 11. access_logging_missing -----------------------------------------------------------------


def test_resources_without_access_logs_are_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_s3_bucket" "data" { bucket = "data" }
resource "aws_lb" "web" { subnets = var.subnets }
resource "aws_cloudfront_distribution" "cdn" { enabled = true }
"""
        },
        tmp_path,
    )
    assert {f.resource for f in _by_rule(findings, "access_logging_missing")} == {
        "aws_s3_bucket.data",
        "aws_lb.web",
        "aws_cloudfront_distribution.cdn",
    }


def test_resources_with_access_logs_and_the_log_bucket_are_not_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_s3_bucket" "data" { bucket = "data" }
resource "aws_s3_bucket" "logs" { bucket = "logs" }
resource "aws_s3_bucket_logging" "data" {
  bucket        = aws_s3_bucket.data.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "s3/"
}
resource "aws_lb" "web" {
  subnets = var.subnets
  access_logs {
    bucket  = aws_s3_bucket.logs.id
    enabled = true
  }
}
resource "aws_lb" "network" {
  load_balancer_type = "network"
  subnets            = var.subnets
}
resource "aws_cloudfront_distribution" "cdn" {
  enabled = true
  logging_config {
    bucket = aws_s3_bucket.logs.bucket_domain_name
  }
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "access_logging_missing")


# --- 12. waf_missing --------------------------------------------------------------------------


def test_public_entry_points_without_waf_are_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_lb" "web" { subnets = var.subnets }
resource "aws_cloudfront_distribution" "cdn" { enabled = true }
"""
        },
        tmp_path,
    )
    assert {f.resource for f in _by_rule(findings, "waf_missing")} == {
        "aws_lb.web",
        "aws_cloudfront_distribution.cdn",
    }


def test_protected_or_internal_entry_points_are_not_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_lb" "web" { subnets = var.subnets }
resource "aws_wafv2_web_acl_association" "web" {
  resource_arn = aws_lb.web.arn
  web_acl_arn  = aws_wafv2_web_acl.this.arn
}
resource "aws_lb" "internal" {
  internal = true
  subnets  = var.subnets
}
resource "aws_cloudfront_distribution" "cdn" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.cdn.arn
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "waf_missing")


# --- 13. subnet_public_ip_on_launch -------------------------------------------------------------


@pytest.mark.parametrize(("value", "expected"), [("true", 1), ("false", 0)])
def test_subnet_public_ip_on_launch(tmp_path: Path, value: str, expected: int) -> None:
    findings = _scan(
        {
            "main.tf": f"""
resource "aws_subnet" "s" {{
  vpc_id                  = "vpc-1"
  cidr_block              = "10.0.0.0/24"
  map_public_ip_on_launch = {value}
}}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "subnet_public_ip_on_launch")) == expected


# --- 14. ecs_container_not_hardened ------------------------------------------------------------


def _task(container: str) -> dict[str, str]:
    return {
        "main.tf": f"""
resource "aws_ecs_task_definition" "t" {{
  family                = "t"
  container_definitions = jsonencode([{container}])
}}
"""
    }


def test_a_root_container_with_a_writable_file_system_is_reported(tmp_path: Path) -> None:
    findings = _scan(_task('{ name = "a", image = "a:1" }'), tmp_path)
    [finding] = _by_rule(findings, "ecs_container_not_hardened")
    assert "readonlyRootFilesystem" in finding.message and "non-root" in finding.message


def test_a_hardened_container_is_not_reported(tmp_path: Path) -> None:
    findings = _scan(
        _task('{ name = "a", image = "a:1", readonlyRootFilesystem = true, user = "1000:1000" }'),
        tmp_path,
    )
    assert not _by_rule(findings, "ecs_container_not_hardened")


def test_container_definitions_from_a_file_are_not_judged(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_ecs_task_definition" "t" {
  family                = "t"
  container_definitions = file("${path.module}/containers.json")
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "ecs_container_not_hardened")


# --- 15 and 16. Cognito ---------------------------------------------------------------------


def _pool(body: str) -> dict[str, str]:
    return {"main.tf": f'resource "aws_cognito_user_pool" "p" {{\n  name = "p"\n{body}\n}}\n'}


@pytest.mark.parametrize(
    "body",
    [
        'email_configuration {\n  email_sending_account = "COGNITO_DEFAULT"\n}',
        'auto_verified_attributes = ["email"]',
    ],
)
def test_the_cognito_default_sender_is_reported(tmp_path: Path, body: str) -> None:
    assert _by_rule(_scan(_pool(body), tmp_path), "cognito_default_email_sender")


@pytest.mark.parametrize(
    "body",
    [
        'auto_verified_attributes = ["email"]\nemail_configuration {\n'
        '  email_sending_account = "DEVELOPER"\n  source_arn = "arn:aws:ses:eu-west-3:1:identity/x"\n}',
        'auto_verified_attributes = ["phone_number"]',
    ],
)
def test_ses_or_no_email_is_not_reported(tmp_path: Path, body: str) -> None:
    assert not _by_rule(_scan(_pool(body), tmp_path), "cognito_default_email_sender")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("", 1),
        ('deletion_protection = "INACTIVE"', 1),
        ('deletion_protection = "ACTIVE"', 0),
        ("lifecycle {\n  prevent_destroy = true\n}", 0),
    ],
)
def test_cognito_deletion_protection(tmp_path: Path, body: str, expected: int) -> None:
    findings = _scan(_pool(body), tmp_path)
    assert len(_by_rule(findings, "cognito_deletion_protection_off")) == expected
    assert not _by_rule(findings, "missing_lifecycle")


# --- 17. lambda_sqs_missing_partial_batch_response -------------------------------------------


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ("", 1),
        ("batch_size = 25", 1),
        ("batch_size = 1", 0),
        ('function_response_types = ["ReportBatchItemFailures"]', 0),
    ],
)
def test_sqs_partial_batch_response(tmp_path: Path, settings: str, expected: int) -> None:
    findings = _scan(
        {
            "main.tf": f"""
resource "aws_sqs_queue" "q" {{ name = "q" }}
resource "aws_lambda_event_source_mapping" "m" {{
  event_source_arn = aws_sqs_queue.q.arn
  function_name    = "f"
  {settings}
}}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "lambda_sqs_missing_partial_batch_response")) == expected


def test_a_kinesis_trigger_is_not_reported(tmp_path: Path) -> None:
    findings = _scan(
        {
            "main.tf": """
resource "aws_lambda_event_source_mapping" "m" {
  event_source_arn  = aws_kinesis_stream.s.arn
  function_name     = "f"
  starting_position = "LATEST"
}
"""
        },
        tmp_path,
    )
    assert not _by_rule(findings, "lambda_sqs_missing_partial_batch_response")


# --- 18. cloudfront_default_certificate ------------------------------------------------------


@pytest.mark.parametrize(
    ("certificate", "expected"),
    [
        ("cloudfront_default_certificate = true", 1),
        (
            'acm_certificate_arn = "arn:aws:acm:us-east-1:1:certificate/x"\n'
            '    ssl_support_method = "sni-only"\n'
            '    minimum_protocol_version = "TLSv1.2_2021"',
            0,
        ),
    ],
)
def test_cloudfront_default_certificate(tmp_path: Path, certificate: str, expected: int) -> None:
    findings = _scan(
        {
            "main.tf": f"""
resource "aws_cloudfront_distribution" "cdn" {{
  enabled = true
  viewer_certificate {{
    {certificate}
  }}
}}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "cloudfront_default_certificate")) == expected


# --- 19. rds_iam_auth_disabled --------------------------------------------------------------


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ('engine = "postgres"', 1),
        ('engine = "postgres"\n  iam_database_authentication_enabled = true', 0),
        ('engine = "sqlserver-ex"', 0),
        ('engine = "aurora-postgresql"\n  cluster_identifier = "c"', 0),
    ],
)
def test_rds_iam_auth(tmp_path: Path, settings: str, expected: int) -> None:
    findings = _scan(
        {
            "main.tf": f"""
resource "aws_db_instance" "db" {{
  identifier = "db"
  {settings}
}}
"""
        },
        tmp_path,
    )
    assert len(_by_rule(findings, "rds_iam_auth_disabled")) == expected
