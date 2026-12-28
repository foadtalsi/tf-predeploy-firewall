"""Arguments a provider refuses, each beside the form it accepts.

Every pair was given to `terraform validate` 1.14.3 and the providers the schemas come from: the
first form is refused, the second accepted.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding, Severity
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.rules.structure_and_security import guidance_for_unknown_type
from tfpdf.schema import KnowledgeBase, signatures
from tfpdf.schema import load as load_schema

SECURITY_GROUP = 'resource "aws_security_group" "a" {\n  name = "a"\n%s\n}\n'
INSTANCE = 'resource "aws_instance" "a" {\n  ami = "ami-1"\n  instance_type = "t3.micro"\n%s\n}\n'
POLICY = 'data "aws_iam_policy_document" "a" {\n  statement {\n%s\n  }\n}\n'
TASK = (
    'resource "aws_ecs_task_definition" "a" {\n  family = "a"\n  container_definitions = "[]"\n'
    '  volume {\n    name = "v"\n%s\n  }\n}\n'
)
RULESET = (
    'resource "cloudflare_ruleset" "a" {\n  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"\n'
    '  name = "a"\n  kind = "zone"\n  phase = "http_request_firewall_custom"\n%s\n}\n'
)
STATE = 'data "terraform_remote_state" "a" {\n  backend = "%s"\n  config = {\n %s\n}\n}\n'
CALL = 'resource "random_pet" "a" {\n  count = 1\n}\noutput "o" {\n  value = %s\n}\n'
CERTIFICATE = 'resource "tls_self_signed_cert" "a" {\n  allowed_uses = []\n  validity_period_hours = 1\n%s\n}\n'
NAMESPACE = 'resource "kubernetes_namespace_v1" "a" {\n%s\n}\n'
LOG_GROUP = 'resource "aws_cloudwatch_log_group" "a" {\n  name = "a"\n%s\n}\n'
NETWORK_RULES = (
    'resource "aws_network_acl" "a" {\n  vpc_id = "vpc-1"\n  ingress {\n    action = "%s"\n'
    '    rule_no = %s\n    from_port = 0\n    to_port = 0\n    protocol = "-1"\n'
    '    cidr_block = "10.0.0.0/8"\n  }\n}\n'
)
SECURITY_RULES = (
    'resource "azurerm_network_security_group" "a" {\n  name = "a"\n  location = "westeurope"\n'
    '  resource_group_name = "a"\n  security_rule {\n    name = "a"\n    direction = "Inbound"\n'
    '    access = "Allow"\n    protocol = "%s"\n    priority = %s\n  }\n}\n'
)

#: The rule, the mistake, and the same configuration without it.
PAIRS = [
    # Missing.
    ("missing_required_argument", 'data "http" "a" {\n}\n', 'data "http" "a" {\n  url = "https://a.b"\n}\n'),
    ("missing_required_argument", TASK % "efs_volume_configuration {\n}", TASK % 'efs_volume_configuration {\n file_system_id = "fs-1"\n}'),
    ("missing_required_argument", 'resource "random_password" "a" {\n}\n', 'resource "random_password" "a" {\n  length = 8\n}\n'),
    # A block, or an argument.
    ("unknown_block", RULESET % 'rules {\n expression = "true"\n action = "block"\n}', RULESET % 'rules = [{\n expression = "true"\n action = "block"\n}]'),
    ("unknown_block", INSTANCE % "root_block_device = {\n encrypted = true\n}", INSTANCE % "root_block_device {\n encrypted = true\n}"),
    ("unknown_block", INSTANCE % 'tags {\n Name = "a"\n}', INSTANCE % 'tags = {\n Name = "a"\n}'),
    ("block_written_twice", INSTANCE % "root_block_device {\n encrypted = true\n}\nroot_block_device {\n}", INSTANCE % 'ebs_block_device {\n device_name = "a"\n}\nebs_block_device {\n device_name = "b"\n}'),
    # The arguments of a function.
    ("function_argument_type", CALL % 'join(",", "a")', CALL % 'join(",", ["a"])'),
    ("function_argument_type", CALL % 'merge({ a = 1 }, [2])', CALL % "merge({ a = 1 }, { b = 2 })"),
    ("function_argument_type", CALL % "length(5)", CALL % 'length("abc")'),
    ("function_argument_type", CALL % 'concat(["a"], "b")', CALL % 'concat(["a"], ["b"])'),
    ("function_argument_type", CALL % 'upper(["a"])', CALL % "upper(5)"),
    ("function_argument_type", CALL % "keys([1])", CALL % 'try(keys([1]), "none")'),
    # Where the state is.
    ("backend_refused", STATE % ("S3", 'bucket = "a"\n key = "b"\n region = "us-east-1"'), STATE % ("s3", 'bucket = "a"\n key = "b"\n region = "us-east-1"')),
    ("backend_refused", STATE % ("s3", 'buckett = "a"\n key = "b"\n region = "us-east-1"'), STATE % ("gcs", 'bucket = "a"')),
    ("backend_refused", STATE % ("s3", 'bucket = "a"\n region = "us-east-1"'), STATE % ("local", "")),
    # What goes together.
    ("combination_not_accepted", 'resource "kubernetes_namespace_v1" "a" {\n  metadata {\n name = "a"\n generate_name = "b"\n}\n}\n', 'resource "kubernetes_namespace_v1" "a" {\n  metadata {\n name = "a"\n generate_name = null\n}\n}\n'),
    ("combination_not_accepted", CERTIFICATE % 'private_key_pem_wo = "a"', CERTIFICATE % 'private_key_pem_wo = "a"\nprivate_key_pem_wo_version = 1'),
    # Kinds.
    ("invalid_argument_type", INSTANCE % 'monitoring = "yes"', INSTANCE % 'monitoring = "true"'),
    ("invalid_argument_type", INSTANCE % 'vpc_security_group_ids = "sg-1"', INSTANCE % 'vpc_security_group_ids = ["sg-1"]'),
    ("invalid_argument_type", INSTANCE % 'subnet_id = ["subnet-1"]', INSTANCE % 'subnet_id = "subnet-1"'),
    ("invalid_argument_type", INSTANCE % 'root_block_device {\n volume_size = "20GB"\n}', INSTANCE % 'root_block_device {\n volume_size = "20"\n}'),
    ("invalid_argument_type", INSTANCE % 'tags = ["a"]', INSTANCE % "tags = {\n a = 1\n}"),
    ("invalid_argument_type", 'variable "ids" {\n  type = list(string)\n}\n' + INSTANCE % "vpc_security_group_ids = [var.ids]", 'variable "ids" {\n  type = list(string)\n}\n' + INSTANCE % "vpc_security_group_ids = var.ids"),
    ("invalid_argument_type", POLICY % 'actions = "s3:GetObject"\nresources = ["*"]', POLICY % 'actions = ["s3:GetObject"]\nresources = ["*"]'),
    # Values.
    ("value_not_accepted", POLICY % 'effect = "allow"\nactions = ["s3:GetObject"]\nresources = ["*"]', POLICY % 'effect = "Allow"\nactions = ["s3:GetObject"]\nresources = ["*"]'),
    ("value_not_accepted", 'resource "random_password" "a" {\n  length = 0\n}\n', 'resource "random_password" "a" {\n  length = 1\n}\n'),
    ("value_not_accepted", LOG_GROUP % "retention_in_days = 45", LOG_GROUP % "retention_in_days = 30"),
    ("value_not_accepted", NETWORK_RULES % ("allow", 40000), NETWORK_RULES % ("ALLOW", 100)),
    ("value_not_accepted", SECURITY_RULES % ("TCP", 100), SECURITY_RULES % ("Tcp", 100)),
    ("value_not_accepted", SECURITY_RULES % ("*", 5000), SECURITY_RULES % ("*", 4096)),
    # Types of resources.
    ("unknown_resource_type", 'resource "azurerm_resource_groups" "a" {\n name = "a"\n location = "westeurope"\n}\n', 'resource "azurerm_resource_group" "a" {\n name = "a"\n location = "westeurope"\n}\n'),
    ("unknown_resource_type", 'resource "random_passwords" "a" {\n length = 8\n}\n', 'resource "random_password" "a" {\n length = 8\n}\n'),
    # Types of variables.
    ("invalid_variable_type", 'variable "a" {\n  type = str\n}\n', 'variable "a" {\n  type = string\n}\n'),
    ("invalid_variable_type", 'variable "a" {\n  type = lists(string)\n}\n', 'variable "a" {\n  type = list(string)\n}\n'),
    ("invalid_variable_type", 'variable "a" {\n  type = map(string, number)\n}\n', 'variable "a" {\n  type = map(map(number))\n}\n'),
    ("invalid_variable_type", 'variable "a" {\n  type = object({ b = integer })\n}\n', 'variable "a" {\n  type = object({ b = optional(number, 1) })\n}\n'),
    ("invalid_variable_type", 'variable "a" {\n  type = set\n}\n', 'variable "a" {\n  type = list\n}\n'),
    # References.
    ("provider_chosen_by_value", 'provider "random" {\n  alias = "b"\n}\nresource "random_password" "a" {\n for_each = toset(["b"])\n provider = each.value\n length = 8\n}\n', 'provider "random" {\n  alias = "b"\n}\nresource "random_password" "a" {\n for_each = toset(["b"])\n provider = random.b\n length = 8\n}\n'),
    ("text_without_quotes", 'variable "size" {\n}\nresource "random_password" "a" {\n length = size\n}\n', 'variable "size" {\n}\nresource "random_password" "a" {\n length = var.size\n}\n'),
    ("text_without_quotes", 'variable "size" {\n}\noutput "a" {\n value = "${size} units"\n}\n', 'variable "size" {\n}\noutput "a" {\n value = "%{for size in [1]}${size}%{endfor}"\n}\n'),
    ("text_without_quotes", 'variable "size" {\n type = object({ a = string })\n}\noutput "a" {\n value = size.a\n}\n', 'variable "size" {\n type = object({ a = string })\n}\noutput "a" {\n value = [for size in [var.size] : size.a]\n}\n'),
]  # fmt: skip


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _found(kb: KnowledgeBase, folder: Path, rule: str, source: str) -> list[Finding]:
    (folder / "main.tf").write_text(source)
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]
    findings = run(changed, kb, default_rules(), RunOptions(repo_dir=str(folder))).findings
    return [finding for finding in findings if finding.rule_name == rule]


@pytest.mark.parametrize(("rule", "mistake", "correct"), PAIRS)
def test_a_mistake_beside_the_correct_form(
    kb: KnowledgeBase, tmp_path: Path, rule: str, mistake: str, correct: str
) -> None:
    findings = _found(kb, tmp_path, rule, mistake)
    assert [finding.severity for finding in findings] == [Severity.HIGH]
    assert re.search(
        "Terraform refuses it|terraform validate refuses it|Terraform fails", findings[0].message
    )
    assert not _found(kb, tmp_path, rule, correct)


def test_who_refuses_the_mistake(kb: KnowledgeBase, tmp_path: Path) -> None:
    # `terraform validate` accepts both: it does not read what a resource will export, nor the
    # blocks a `dynamic` one generates.
    group = SECURITY_GROUP % ""
    exported = group + INSTANCE % "vpc_security_group_ids = aws_security_group.a.id"
    [finding] = _found(kb, tmp_path, "invalid_argument_type", exported)
    assert finding.message.endswith("the plan fails")
    generated = 'variable "on" {\n}\n' + INSTANCE % (
        'dynamic "root_block_device" {\n for_each = var.on ? [1] : []\n content {\n'
        '  volume_size = "20GB"\n }\n}'
    )
    [finding] = _found(kb, tmp_path, "invalid_argument_type", generated)
    assert finding.message.endswith("as soon as it is generated")


def test_the_provider_waits_for_every_block_of_a_list(kb: KnowledgeBase, tmp_path: Path) -> None:
    fraction = 'ingress {\n from_port = 1\n to_port = 1.5\n protocol = "tcp"\n}\n'
    beside = 'ingress {\n from_port = 1\n to_port = 2\n protocol = "tcp"\n cidr_blocks = [%s]\n}'
    known = SECURITY_GROUP % (fraction + beside % '"10.0.0.0/8"')
    [finding] = _found(kb, tmp_path, "value_not_accepted", known)
    assert finding.message.endswith("terraform validate refuses it")
    reads = 'variable "cidr" {\n}\n' + SECURITY_GROUP % (fraction + beside % "var.cidr")
    [finding] = _found(kb, tmp_path, "value_not_accepted", reads)
    assert finding.message.endswith("the plan fails")
    without_protocol = fraction.replace("1.5", "2").replace(' protocol = "tcp"\n', "")
    reads = 'variable "cidr" {\n}\n' + SECURITY_GROUP % (without_protocol + beside % "var.cidr")
    [finding] = _found(kb, tmp_path, "missing_required_argument", reads)
    assert finding.message.endswith("the plan fails")
    statements = 'statement {\n effect = "Allows"\n}\nstatement {\n resources = [var.arn]\n}\n'
    document = f'data "aws_iam_policy_document" "a" {{\n{statements}}}\nvariable "arn" {{\n}}\n'
    [finding] = _found(kb, tmp_path, "value_not_accepted", document)
    assert finding.message.endswith("the plan fails")


def test_the_type_suggested_is_always_the_same() -> None:
    assert "`aws_lb_target_group`" in (guidance_for_unknown_type("aws_lb_target") or "")


def test_an_instance_is_read_before_its_attribute(kb: KnowledgeBase, tmp_path: Path) -> None:
    # Without its index, aws_security_group.a is a list: another rule says so.
    group = SECURITY_GROUP % "  count = 2"
    for ids, count in (("a[0].id", 1), ("a[*].id", 0), ("a.id", 0)):
        source = group + INSTANCE % f"vpc_security_group_ids = aws_security_group.{ids}"
        assert len(_found(kb, tmp_path, "invalid_argument_type", source)) == count


def test_another_version_of_the_provider_is_not_judged(kb: KnowledgeBase, tmp_path: Path) -> None:
    pinned = (
        "terraform {\n  required_providers {\n    cloudflare = {\n"
        '      source = "cloudflare/cloudflare"\n      version = "%s"\n    }\n  }\n}\n'
    )
    blocks = RULESET % 'rules {\n expression = "true"\n action = "block"\n}'
    record = 'resource "cloudflare_record" "a" {\n}\n'
    for version, count in (("~> 4.0", 0), ("~> 5.0", 1)):
        assert len(_found(kb, tmp_path, "unknown_block", pinned % version + blocks)) == count
        found = _found(kb, tmp_path, "unknown_resource_type", pinned % version + record)
        assert len(found) == count
    assert "use cloudflare_dns_record" in found[0].message


def test_a_type_that_may_be_more_recent(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = 'resource "google_quantum_teleporter" "a" {\n}\n'
    [finding] = _found(kb, tmp_path, "unknown_resource_type", source)
    assert finding.severity is Severity.MEDIUM
    # A provider without a schema here, and a variant of one, say nothing.
    for silent in (
        'resource "acme_teleporter" "a" {\n}\n',
        source.replace("{\n}", "{\n  provider = google-private\n}"),
    ):
        assert not _found(kb, tmp_path, "unknown_resource_type", silent)


def test_a_provider_name_with_a_typing_mistake(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = 'resource "cloduflare_dns_record" "a" {\n}\n'
    [finding] = _found(kb, tmp_path, "unknown_resource_type", source)
    assert "did you mean cloudflare_dns_record" in finding.message


def test_successors_exist() -> None:
    from tfpdf.rules.resource_types import SUCCESSORS

    for old, new in SUCCESSORS.items():
        known = signatures.resource_types(old.partition("_")[0])
        assert old not in known
        assert new in known


# --- what is read of a resource -------------------------------------------

READ = """
resource "aws_eks_cluster" "one" {
  name     = "a"
  role_arn = "arn:aws:iam::123456789012:role/a"
  vpc_config {
    subnet_ids = ["subnet-1"]
  }
}
resource "aws_eip" "counted" {
  count = 2
}
resource "aws_eip" "named" {
  for_each = toset(["a"])
}
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
data "aws_eks_cluster" "read" {
  name = "a"
}
output "o" {
  value = %s
}
"""


@pytest.mark.parametrize(
    ("read", "problem"),
    [
        ("aws_eks_cluster.one.certificate_authority.data", "is a list: write"),
        ("aws_eks_cluster.one.certificate_authority[0].datas", "did you mean data?"),
        ("aws_eks_cluster.one.vpc_config.subnet_ids", "is a list: write"),
        ("aws_eks_cluster.one.vpc_config[0].subnet_ids[0]", "is a set and has no numbered element"),
        ("aws_eks_cluster.one.identity[0].oidc.issuer", "aws_eks_cluster.one.identity[0].oidc[0]"),
        ("data.aws_eks_cluster.read.certificate_authority.data", "is a list: write"),
        ("try(aws_vpc.main.id.arn, null)", 'is a text and has no attribute "arn"'),
        ("aws_vpc.main.id.arn", 'is a text and has no attribute "arn"'),
        ("aws_vpc.main.arn[0]", "is a text and has no element"),
        ("aws_eip.counted.*.id.0", "aws_eip.counted[*].id is a text and has no element"),
        ("aws_eip.counted[*].id[0]", "aws_eip.counted[*].id is a text and has no element"),
        ("[for eip in aws_eip.counted : eip.adress]", "did you mean address?"),
        ("{ for name, eip in aws_eip.named : name => eip.adress }", "did you mean address?"),
        ("values(aws_eip.named)[*].adress", "did you mean address?"),
        ("one(aws_eip.counted).adress", "did you mean address?"),
        ("one(aws_eip.counted[*]).adress", "did you mean address?"),
        ("[for v in aws_eks_cluster.one.vpc_config : v.subnets]", 'has no attribute "subnets"'),
    ],
)
def test_a_path_that_does_not_exist(
    kb: KnowledgeBase, tmp_path: Path, read: str, problem: str
) -> None:
    [finding] = _found(kb, tmp_path, "attribute_misread", READ % read)
    assert problem in finding.message
    assert finding.severity is Severity.HIGH


@pytest.mark.parametrize(
    "read",
    [
        "aws_eks_cluster.one.certificate_authority[0].data",
        "aws_eks_cluster.one.certificate_authority.0.data",
        "aws_eks_cluster.one.certificate_authority[*].data",
        "one(aws_eks_cluster.one.certificate_authority).data",
        "one(aws_eks_cluster.one.vpc_config[0].subnet_ids)",
        "tolist(aws_eks_cluster.one.vpc_config[0].subnet_ids)[0]",
        "aws_vpc.main.tags.Name",
        'aws_vpc.main.tags["Name"]',
        # The first id of all of them: the older form reads the list, not each element.
        "aws_eip.counted.*.id[0]",
        "aws_eks_cluster.one.*.certificate_authority.0.data[0]",
        "aws_eip.counted[*].id",
        "[for eip in aws_eip.counted : eip.address]",
        '[for eip in values(aws_eip.named) : eip.address if eip.domain == "vpc"]',
        # The variable of the inner loop hides the outer one.
        "[for eip in aws_eip.counted : [for eip in [{ x = 1 }] : eip.x]]",
        "try([for eip in aws_eip.counted : eip.adress], null)",
    ],
)
def test_a_path_that_exists(kb: KnowledgeBase, tmp_path: Path, read: str) -> None:
    assert not _found(kb, tmp_path, "attribute_misread", READ % read)


def test_each_value_stands_for_an_instance(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = READ % "1" + (
        'resource "aws_eip" "chained" {\n  for_each = aws_eip.named\n'
        "  tags     = { a = each.value.%s }\n}\n"
    )
    [finding] = _found(kb, tmp_path, "attribute_misread", source % "adress")
    assert "did you mean address?" in finding.message
    assert not _found(kb, tmp_path, "attribute_misread", source % "address")


# --- sensitive outputs ----------------------------------------------------

SENSITIVE = """
resource "random_password" "one" {
  length = 8
}
resource "random_password" "counted" {
  count  = 2
  length = 8
}
locals {
  shown = [for password in random_password.counted : password.result]
}
output "o" {
  value = %s
}
"""


@pytest.mark.parametrize(
    "value",
    [
        "random_password.one.result",
        "random_password.one",
        "[random_password.one]",
        "random_password.counted",
        "random_password.counted[*].result",
        "[for password in random_password.counted : password.result]",
        "length(random_password.one.result)",
        "local.shown",
    ],
)
def test_an_output_that_shows_a_sensitive_value(
    kb: KnowledgeBase, tmp_path: Path, value: str
) -> None:
    [finding] = _found(kb, tmp_path, "sensitive_output_not_marked", SENSITIVE % value)
    assert "which is sensitive" in finding.message


@pytest.mark.parametrize(
    "value",
    [
        "random_password.one.length",
        "nonsensitive(random_password.one.result)",
        "{ for i, password in random_password.counted : i => password.length }",
        "keys(random_password.one)",
        "random_password.counted[*].length",
    ],
)
def test_an_output_that_shows_nothing_sensitive(
    kb: KnowledgeBase, tmp_path: Path, value: str
) -> None:
    assert not _found(kb, tmp_path, "sensitive_output_not_marked", SENSITIVE % value)


# --- the arguments of a module --------------------------------------------

CALLED = """
variable "names" {
  type = list(string)
}
variable "size" {
  type    = number
  default = 1
}
variable "rules" {
  type    = map(object({ port = number, cidrs = optional(list(string)) }))
  default = {}
}
"""

CALLER = """
resource "random_pet" "a" {
}
module "called" {
  source = "./called"
  %s
}
"""


def _module_findings(kb: KnowledgeBase, tmp_path: Path, arguments: str) -> list[Finding]:
    (tmp_path / "called").mkdir(exist_ok=True)
    (tmp_path / "called" / "main.tf").write_text(CALLED)
    return _found(kb, tmp_path, "module_argument_type", CALLER % arguments)


@pytest.mark.parametrize(
    ("arguments", "problem"),
    [
        ('names = "a"', '"names" is a string, not a list'),
        ("names = random_pet.a.id", '"names" is a string, not a list'),
        ('names = ["a", ["b"]]', "element 1 of"),
        ('names = []\n  size = "large"', '"size" "large" is not a number'),
        ("names = []\n  rules = { web = { cidrs = [] } }", 'has no "port"'),
        ("names = []\n  rules = { web = { port = 1, cidrs = {} } }", "is a map, not a list"),
    ],
)
def test_a_module_given_another_type(
    kb: KnowledgeBase, tmp_path: Path, arguments: str, problem: str
) -> None:
    [finding] = _module_findings(kb, tmp_path, arguments)
    assert problem in finding.message


NAMED = "object({ name = string })"


@pytest.mark.parametrize(
    ("given", "declared", "problem"),
    [
        (f"list({NAMED})", "list(object({ name = string, id = string }))", 'has no "id"'),
        (f"map({NAMED})", "map(object({ name = list(string) }))", "is a string, not a list"),
        ("map(string)", "object({ a = object({ b = string }) })", "is a string, not an object"),
        ("object({ a = list(string) })", "map(string)", "is a list, not a string"),
        ("number", "bool", "is a number, not a bool"),
        # Terraform accepts these.
        (f"list({NAMED})", "list(object({ name = string, id = optional(string) }))", ""),
        ("map(string)", NAMED, ""),
        ("map(string)", "object({ a = optional(object({ b = string })) })", ""),
        ("object({ a = optional(string) })", "object({ a = string })", ""),
        ("set(string)", "list(number)", ""),
        ("list", f"list({NAMED})", ""),
        ("any", "list(string)", ""),
    ],
)
def test_a_module_given_a_variable_of_another_type(
    kb: KnowledgeBase, tmp_path: Path, given: str, declared: str, problem: str
) -> None:
    (tmp_path / "called").mkdir()
    (tmp_path / "called" / "main.tf").write_text(f'variable "a" {{\n  type = {declared}\n}}\n')
    source = (
        f'variable "a" {{\n  type = {given}\n}}\n'
        'module "called" {\n  source = "./called"\n  a = var.a\n}\n'
    )

    messages = [f.message for f in _found(kb, tmp_path, "module_argument_type", source)]

    assert len(messages) == (1 if problem else 0)
    assert all(problem in message for message in messages)


@pytest.mark.parametrize(
    "arguments",
    [
        'names = ["a", 1, true]',
        "names = [random_pet.a.id]",
        "names = random_pet.a[*].id",
        'names = []\n  size = "2"',
        "names = null",
        "names = []\n  rules = { web = { port = 1, more = 2 } }",
    ],
)
def test_a_module_given_what_it_declares(kb: KnowledgeBase, tmp_path: Path, arguments: str) -> None:
    assert not _module_findings(kb, tmp_path, arguments)
