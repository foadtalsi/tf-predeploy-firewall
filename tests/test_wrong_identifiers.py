"""Arguments given the identifier of another thing. Terraform validate accepts all of these."""

from __future__ import annotations

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import default_rules, run
from tfpdf.schema import KnowledgeBase, signatures
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _messages(kb: KnowledgeBase, type_: str, arguments: str, block: str = "resource") -> list[str]:
    source = f'{block} "{type_}" "a" {{\n  {arguments}\n}}\n'
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]
    findings = run(changed, kb, default_rules()).findings
    return [f.message for f in findings if f.rule_name == "wrong_identifier"]


@pytest.mark.parametrize(
    ("type_", "arguments", "expected"),
    [
        ("aws_instance", "subnet_id = aws_vpc.a.id", "aws_vpc.a.id is the ID of a VPC"),
        ("aws_instance", "subnet_id = aws_subnet.a[0].arn", "its ARN: write aws_subnet.a.id"),
        ("aws_instance", "subnet_id = module.network.vpc_id", "the ID of a VPC"),
        ("aws_instance", "vpc_security_group_ids = [aws_security_group.a.name]", "its name"),
        ("aws_instance", "iam_instance_profile = aws_iam_role.a.name", "an instance profile"),
        ("aws_lambda_function", "role = aws_iam_role.a.name", "write aws_iam_role.a.arn"),
        ("aws_lambda_function", "role = aws_iam_policy.a.arn", "takes an IAM role"),
        ("aws_lambda_function", "kms_key_arn = aws_iam_role.a.arn", "takes the ARN of a KMS key"),
        ("aws_lb_listener", "load_balancer_arn = aws_lb_target_group.a.arn", "a load balancer"),
        ("aws_route", "gateway_id = aws_nat_gateway.a.id", "an internet gateway"),
        ("aws_sqs_queue_policy", "queue_url = aws_sqs_queue.a.arn", "write aws_sqs_queue.a.url"),
        ("aws_route53_record", "zone_id = aws_route53_zone.a.name", "aws_route53_zone.a.zone_id"),
        ("aws_s3_bucket_policy", "bucket = aws_s3_bucket.a.arn", "write aws_s3_bucket.a.id"),
        ("azurerm_subnet", "resource_group_name = azurerm_resource_group.a.id", "takes a name"),
        ("azurerm_private_endpoint", "subnet_id = azurerm_virtual_network.a.id", "the ID of azurerm_subnet"),
        ("azurerm_key_vault", "tenant_id = azurerm_key_vault.a.id", "takes a UUID"),
        ("azurerm_mssql_database", "server_id = azurerm_mssql_server.a.fully_qualified_domain_name",
         "write azurerm_mssql_server.a.id"),
        ("azurerm_role_assignment", "principal_id = azurerm_user_assigned_identity.a.client_id",
         "write azurerm_user_assigned_identity.a.principal_id"),
        ("azurerm_role_assignment", "scope = azurerm_resource_group.a.name", "a.id"),
        ("azurerm_storage_account", "location = azurerm_resource_group.a.name", "takes a region"),
        ("google_kms_crypto_key", "key_ring = google_kms_key_ring.a.name", "write google_kms"),
        ("google_compute_url_map", "default_service = google_compute_health_check.a.id",
         "takes a google_compute_backend_service"),
        ("google_compute_subnetwork", "network = google_compute_subnetwork.a.id", "takes a google"),
        ("google_project_iam_member", "member = google_service_account.a.email", "a.member"),
    ],
)  # fmt: skip
def test_the_identifier_of_another_thing(
    kb: KnowledgeBase, type_: str, arguments: str, expected: str
) -> None:
    messages = _messages(kb, type_, arguments)

    assert len(messages) == 1, messages
    assert expected in messages[0]


@pytest.mark.parametrize(
    ("type_", "arguments"),
    [
        ("aws_instance", "subnet_id = var.public ? aws_subnet.a.id : module.network.subnet_id"),
        ("aws_instance", "subnet_id = element(aws_subnet.a[*].id, 0)"),
        ("aws_instance", "security_groups = [aws_security_group.a.name]"),
        ("aws_instance", "iam_instance_profile = aws_iam_instance_profile.a.name"),
        ("aws_iam_role_policy", "role = data.aws_iam_instance_profile.a.role_name"),
        ("aws_storagegateway_cached_iscsi_volume", "network_interface_id = aws_instance.a.private_ip"),
        ("aws_s3control_bucket_policy", "bucket = aws_s3control_bucket.a.arn"),
        ("aws_route", "gateway_id = aws_vpn_gateway.a.id"),
        ("aws_vpc_endpoint", "vpc_id = aws_default_vpc.a.id"),
        ("azurerm_subnet", "resource_group_name = azurerm_resource_group.a.name"),
        ("azurerm_role_assignment", "principal_id = azurerm_user_assigned_identity.a.principal_id"),
        ("azurerm_role_assignment", "scope = azurerm_storage_container.a.resource_manager_id"),
        ("google_container_node_pool", "cluster = google_container_cluster.a.id"),
        ("google_compute_subnetwork", "network = google_compute_network.a.name"),
    ],
)  # fmt: skip
def test_what_the_cloud_accepts(kb: KnowledgeBase, type_: str, arguments: str) -> None:
    assert _messages(kb, type_, arguments) == []


def test_an_identifier_given_through_a_local(kb: KnowledgeBase) -> None:
    source = (
        "locals {\n  network = aws_vpc.a.id\n}\n"
        'resource "aws_instance" "a" {\n  subnet_id = local.network\n}\n'
    )
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]
    findings = run(changed, kb, default_rules()).findings

    [finding] = [finding for finding in findings if finding.rule_name == "wrong_identifier"]
    assert finding.line == 5
    assert "aws_vpc.a.id is the ID of a VPC" in finding.message


def test_an_azure_identifier_without_its_names() -> None:
    subnet = (
        "/subscriptions/1/resourceGroups/g/providers/Microsoft.Network/virtualNetworks/n/subnets/s"
    )

    assert signatures.azure_identifier(subnet) == "microsoft.network/virtualnetworks/subnets"
    assert signatures.azure_identifier("/subscriptions/1/resourceGroups/g") == "resourcegroups"
    assert signatures.azure_identifiers()["azurerm_subnet"].endswith("virtualnetworks/subnets")
