"""Contextual severity: ports behind an open firewall rule, deletion protection already set, and
the directory a file sits in."""

from __future__ import annotations

import pytest

from tfpdf.cli import pathcontext
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Category, Finding, Severity
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _findings_of(kb: KnowledgeBase, source: str, rule: str, **options: bool) -> list[Finding]:
    result = run(
        [ChangedFile(path="main.tf", head_content=source.encode())],
        kb,
        default_rules(),
        RunOptions(**options),
    )
    return [finding for finding in result.findings if finding.rule_name == rule]


def _security_group(from_port: int, to_port: int, protocol: str = "tcp") -> str:
    return f'''resource "aws_security_group" "web" {{
  name = "web"
  ingress {{
    from_port   = {from_port}
    to_port     = {to_port}
    protocol    = "{protocol}"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
'''


def test_an_open_ssh_port_is_critical(kb: KnowledgeBase) -> None:
    [finding] = _findings_of(kb, _security_group(22, 22), "open_cidr_in_block")

    assert finding.severity == Severity.CRITICAL
    assert "22 (SSH)" in finding.message


def test_an_open_web_port_is_medium(kb: KnowledgeBase) -> None:
    [finding] = _findings_of(kb, _security_group(443, 443), "open_cidr_in_block")

    assert finding.severity == Severity.MEDIUM
    assert "only web port 443" in finding.message


def test_every_protocol_open_is_critical(kb: KnowledgeBase) -> None:
    [finding] = _findings_of(kb, _security_group(0, 0, "-1"), "open_cidr_in_block")

    assert finding.severity == Severity.CRITICAL
    assert "every port" in finding.message


def test_a_port_range_with_a_database_port_is_critical(kb: KnowledgeBase) -> None:
    [finding] = _findings_of(kb, _security_group(5000, 5500), "open_cidr_in_block")

    assert finding.severity == Severity.CRITICAL
    assert "5432 (PostgreSQL)" in finding.message


def test_other_ports_keep_the_rule_severity(kb: KnowledgeBase) -> None:
    [finding] = _findings_of(kb, _security_group(8443, 8443), "open_cidr_in_block")

    assert finding.severity == Severity.HIGH
    assert "[severity" not in finding.message


def test_a_security_group_rule_reads_its_own_ports(kb: KnowledgeBase) -> None:
    source = """resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
"""
    [finding] = _findings_of(kb, source, "open_cidr")

    assert finding.severity == Severity.CRITICAL
    assert "3389 (RDP)" in finding.message


@pytest.mark.parametrize(
    ("allow", "severity"),
    [
        ('protocol = "tcp"\n    ports = ["22"]', Severity.CRITICAL),
        ('protocol = "tcp"\n    ports = ["443"]', Severity.MEDIUM),
        ('protocol = "icmp"', Severity.LOW),
        ('protocol = "all"', Severity.CRITICAL),
    ],
)
def test_a_google_firewall_reads_its_allow_blocks(
    kb: KnowledgeBase, allow: str, severity: Severity
) -> None:
    source = f"""resource "google_compute_firewall" "rule" {{
  name          = "rule"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
  allow {{
    {allow}
  }}
}}
"""
    [finding] = _findings_of(kb, source, "open_source_ranges")

    assert finding.severity == severity


def test_ports_from_a_variable_leave_the_severity_alone(kb: KnowledgeBase) -> None:
    source = """resource "aws_security_group_rule" "app" {
  type              = "ingress"
  from_port         = var.port
  to_port           = var.port
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
"""
    [finding] = _findings_of(kb, source, "open_cidr")

    assert finding.severity == Severity.HIGH


def test_missing_lifecycle_is_low_when_deletion_protection_is_on(kb: KnowledgeBase) -> None:
    source = """resource "aws_db_instance" "orders" {
  identifier          = "orders"
  deletion_protection = true
  skip_final_snapshot = true
}
"""
    [finding] = _findings_of(kb, source, "missing_lifecycle")

    assert finding.severity == Severity.LOW
    assert "deletion_protection = true" in finding.message


def test_missing_lifecycle_is_dropped_when_protected_and_snapshotted(kb: KnowledgeBase) -> None:
    """Deletion protection plus a final snapshot already make a destroy refused or recoverable."""
    source = """resource "aws_db_instance" "orders" {
  identifier          = "orders"
  deletion_protection = true
}
"""
    assert not _findings_of(kb, source, "missing_lifecycle")


def test_contextual_severity_can_be_turned_off(kb: KnowledgeBase) -> None:
    [finding] = _findings_of(
        kb, _security_group(22, 22), "open_cidr_in_block", contextual_severity=False
    )

    assert finding.severity == Severity.HIGH


def _finding(path: str, rule: str, severity: Severity, category: Category | str) -> Finding:
    return Finding(
        file=path,
        line=1,
        category=category,
        severity=severity,
        resource="aws_db_instance.orders",
        message="m",
        rule_name=rule,
    )


def test_a_non_production_path_lowers_findings_to_low() -> None:
    finding = _finding(
        "examples/complete/main.tf", "public_data_store", Severity.HIGH, Category.PUBLIC_EXPOSURE
    )

    pathcontext.adjust_for_path_context(
        [finding], pathcontext.DEFAULT_NONPRODUCTION_PATHS, pathcontext.DEFAULT_PRODUCTION_PATHS
    )

    assert finding.severity == Severity.LOW
    assert "non-production path" in finding.message


def test_a_key_in_a_credential_format_keeps_its_severity_in_a_non_production_path() -> None:
    """An AKIA key in a test fixture is still a key anyone can use."""
    finding = _finding(
        "test/fixtures/main.tf",
        "credential_value_aws_access_key",
        Severity.CRITICAL,
        Category.TUTORIAL_PATTERN,
    )

    pathcontext.adjust_for_path_context(
        [finding], pathcontext.DEFAULT_NONPRODUCTION_PATHS, pathcontext.DEFAULT_PRODUCTION_PATHS
    )

    assert finding.severity == Severity.CRITICAL


def test_a_password_in_an_example_is_lowered() -> None:
    """The value an example runs with is written to be read; it does not block the module."""
    finding = _finding(
        "modules/proxysql/examples/advanced/1-example.tf",
        "hardcoded_credential",
        Severity.CRITICAL,
        Category.TUTORIAL_PATTERN,
    )

    pathcontext.adjust_for_path_context(
        [finding], pathcontext.DEFAULT_NONPRODUCTION_PATHS, pathcontext.DEFAULT_PRODUCTION_PATHS
    )

    assert finding.severity == Severity.LOW


@pytest.mark.parametrize("caller", ["tests/base/1-example.tf", "_example/main.tf"])
def test_a_module_judged_with_an_examples_value_is_lowered(caller: str) -> None:
    """The module's own file is not an example, but the value the finding judges came from one."""
    finding = _finding(
        "main.tf", "hardcoded_credential", Severity.CRITICAL, Category.TUTORIAL_PATTERN
    )
    finding.value_set_in = caller

    pathcontext.adjust_for_path_context(
        [finding], pathcontext.DEFAULT_NONPRODUCTION_PATHS, pathcontext.DEFAULT_PRODUCTION_PATHS
    )

    assert finding.severity == Severity.LOW


def test_a_module_judged_with_a_production_callers_value_keeps_its_severity() -> None:
    finding = _finding("main.tf", "public_data_store", Severity.HIGH, Category.PUBLIC_EXPOSURE)
    finding.value_set_in = "envs/staging/main.tf"

    pathcontext.adjust_for_path_context(
        [finding], pathcontext.DEFAULT_NONPRODUCTION_PATHS, pathcontext.DEFAULT_PRODUCTION_PATHS
    )

    assert finding.severity == Severity.HIGH


def test_a_production_path_raises_data_loss_findings() -> None:
    data_loss = _finding(
        "envs/prod/database.tf", "missing_lifecycle", Severity.MEDIUM, Category.MISSING_LIFECYCLE
    )
    exposure = _finding(
        "envs/prod/database.tf", "public_data_store", Severity.HIGH, Category.PUBLIC_EXPOSURE
    )

    pathcontext.adjust_for_path_context(
        [data_loss, exposure],
        pathcontext.DEFAULT_NONPRODUCTION_PATHS,
        pathcontext.DEFAULT_PRODUCTION_PATHS,
    )

    assert data_loss.severity == Severity.HIGH
    assert "production path" in data_loss.message
    assert exposure.severity == Severity.HIGH


def test_an_example_inside_production_is_still_an_example() -> None:
    finding = _finding(
        "prod/examples/main.tf", "missing_lifecycle", Severity.MEDIUM, Category.MISSING_LIFECYCLE
    )

    pathcontext.adjust_for_path_context(
        [finding], pathcontext.DEFAULT_NONPRODUCTION_PATHS, pathcontext.DEFAULT_PRODUCTION_PATHS
    )

    assert finding.severity == Severity.LOW


def test_empty_path_lists_change_nothing() -> None:
    finding = _finding(
        "examples/main.tf", "public_data_store", Severity.HIGH, Category.PUBLIC_EXPOSURE
    )

    pathcontext.adjust_for_path_context([finding], [], [])

    assert finding.severity == Severity.HIGH
