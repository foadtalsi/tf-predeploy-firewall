"""Configurations Terraform or AWS refuses, each beside the correct form it is confused with.

What Terraform does with every case of `TERRAFORM_CASES` was checked by running `terraform validate`
and `terraform plan` 1.14.3 on it: it refuses the reported ones and plans the others.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema

#: rule, whether it is reported, configuration.
TERRAFORM_CASES = [
    # --- functions
    ("unknown_function_call", True, 'locals {\n  a = lowercase("A")\n}'),
    ("unknown_function_call", True, 'locals {\n  a = replace("a", "b")\n}'),
    ("unknown_function_call", True, "locals {\n  a = range(1, 2, 3, 4)\n}"),
    ("unknown_function_call", True, 'locals {\n  a = ["x", { b = "${upper()}" }]\n}'),
    ("unknown_function_call", False, 'locals {\n  a = core::lower("A")\n}'),
    ("unknown_function_call", False, "locals {\n  a = max([1, 2]...)\n}"),
    ("unknown_function_call", False, 'locals {\n  a = replace(["a", "b", "c"]...)\n}'),
    ("unknown_function_call", False, 'locals {\n  a = lookup({ b = 1 }, "b")\n}'),
    (
        "unknown_function_call",
        False,
        'variable "a" {\n  type    = list(object({ b = optional(string) }))\n  default = []\n}',
    ),
    ("unknown_function_call", True, 'locals {\n  a = map("b", 1)\n}'),
    # --- cycles
    ("dependency_cycle", True, "locals {\n  a = local.b\n  b = [local.a]\n}"),
    ("dependency_cycle", True, "locals {\n  a = local.a\n}"),
    (
        "dependency_cycle",
        True,
        'resource "terraform_data" "a" {\n  input = terraform_data.b.id\n}\n'
        'resource "terraform_data" "b" {\n  input = local.c\n}\n'
        "locals {\n  c = terraform_data.a.id\n}",
    ),
    (
        "dependency_cycle",
        True,
        'resource "terraform_data" "a" {\n  depends_on = [terraform_data.b]\n}\n'
        'resource "terraform_data" "b" {\n  input = terraform_data.a.id\n}',
    ),
    (
        "dependency_cycle",
        False,
        'resource "terraform_data" "a" {\n  input = 1\n  lifecycle {\n'
        "    ignore_changes = [input]\n  }\n}\n"
        'resource "terraform_data" "b" {\n  input = terraform_data.a.id\n}\n'
        "locals {\n  c = [terraform_data.a.id, terraform_data.b.id]\n}",
    ),
    (
        "dependency_cycle",
        False,
        "locals {\n  a = [for b in [1] : b]\n  b = local.a\n}",
    ),
    (
        "dependency_cycle",
        False,
        'resource "terraform_data" "a" {\n  provisioner "local-exec" {\n'
        '    command = "echo ${terraform_data.a.id}"\n  }\n}',
    ),
    (
        "dependency_cycle",
        True,
        'resource "terraform_data" "a" {\n  lifecycle {\n    postcondition {\n'
        '      condition     = terraform_data.a.id != ""\n      error_message = "Empty."\n'
        "    }\n  }\n}",
    ),
    # --- for_each
    (
        "invalid_for_each_type",
        True,
        'resource "terraform_data" "a" {\n  for_each = ["x", "y"]\n}',
    ),
    (
        "invalid_for_each_type",
        True,
        'variable "names" {\n  type    = list(string)\n  default = ["x"]\n}\n'
        'resource "terraform_data" "a" {\n  for_each = var.names\n}',
    ),
    (
        "invalid_for_each_type",
        True,
        'locals {\n  names = [for name in ["x"] : upper(name)]\n}\n'
        'resource "terraform_data" "a" {\n  for_each = local.names\n}',
    ),
    ("invalid_for_each_type", True, 'resource "terraform_data" "a" {\n  for_each = "x"\n}'),
    (
        "invalid_for_each_type",
        True,
        'resource "terraform_data" "a" {\n  for_each = keys({ x = 1 })\n}',
    ),
    (
        "invalid_for_each_type",
        False,
        'resource "terraform_data" "a" {\n  for_each = toset(["x", "y"])\n}',
    ),
    (
        "invalid_for_each_type",
        False,
        'resource "terraform_data" "a" {\n  for_each = { for name in ["x"] : name => name }\n}',
    ),
    (
        "invalid_for_each_type",
        False,
        'variable "names" {\n  type    = set(string)\n  default = ["x"]\n}\n'
        'resource "terraform_data" "a" {\n  for_each = var.names\n}',
    ),
    # --- count and each
    (
        "loop_value_outside_loop",
        True,
        'resource "terraform_data" "a" {\n  input = "x-${count.index}"\n}',
    ),
    (
        "loop_value_outside_loop",
        True,
        'resource "terraform_data" "a" {\n  count = 2\n  input = each.key\n}',
    ),
    ("loop_value_outside_loop", True, "locals {\n  a = count.index\n}"),
    (
        "loop_value_outside_loop",
        False,
        'resource "terraform_data" "a" {\n  count = 2\n  input = count.index\n}\n'
        'resource "terraform_data" "b" {\n  for_each = toset(["x"])\n  input    = each.key\n}',
    ),
    ("loop_value_outside_loop", False, 'locals {\n  a = [for each in ["x"] : each]\n}'),
    # --- defaults
    (
        "invalid_variable_default",
        True,
        'variable "a" {\n  type    = number\n  default = "three"\n}',
    ),
    ("invalid_variable_default", True, 'variable "a" {\n  type    = string\n  default = []\n}'),
    (
        "invalid_variable_default",
        True,
        'variable "a" {\n  type    = list(string)\n  default = "x"\n}',
    ),
    (
        "invalid_variable_default",
        True,
        'variable "a" {\n  type    = map(number)\n  default = { b = "x" }\n}',
    ),
    (
        "invalid_variable_default",
        True,
        'variable "a" {\n  type    = object({ b = string, c = number })\n  default = { b = "x" }\n}',
    ),
    (
        "invalid_variable_default",
        True,
        'variable "a" {\n  type    = tuple([string, number])\n  default = ["x"]\n}',
    ),
    ("invalid_variable_default", True, 'variable "a" {\n  type    = bool\n  default = "yes"\n}'),
    ("invalid_variable_default", False, 'variable "a" {\n  type    = number\n  default = "3"\n}'),
    ("invalid_variable_default", False, 'variable "a" {\n  type    = string\n  default = 3\n}'),
    ("invalid_variable_default", False, 'variable "a" {\n  type    = bool\n  default = "true"\n}'),
    (
        "invalid_variable_default",
        False,
        'variable "a" {\n  type    = map(any)\n  default = null\n}',
    ),
    (
        "invalid_variable_default",
        False,
        'variable "a" {\n  type    = object({ b = string, c = optional(number, 1) })\n'
        '  default = { b = "x", d = 1 }\n}',
    ),
    (
        "invalid_variable_default",
        False,
        'variable "a" {\n  type    = set(string)\n  default = ["x", 1]\n}',
    ),
    # --- outputs
    (
        "sensitive_output_not_marked",
        True,
        'variable "a" {\n  sensitive = true\n  default   = "x"\n}\n'
        'output "b" {\n  value = "is ${var.a}"\n}',
    ),
    (
        "sensitive_output_not_marked",
        True,
        'variable "a" {\n  sensitive = true\n  default   = "x"\n}\n'
        'locals {\n  c = upper(var.a)\n}\noutput "b" {\n  value = local.c\n}',
    ),
    (
        "sensitive_output_not_marked",
        False,
        'variable "a" {\n  sensitive = true\n  default   = "x"\n}\n'
        'output "b" {\n  value     = var.a\n  sensitive = true\n}',
    ),
    (
        "sensitive_output_not_marked",
        False,
        'variable "a" {\n  sensitive = true\n  default   = "x"\n}\n'
        'output "b" {\n  value = nonsensitive(var.a)\n}',
    ),
    (
        "sensitive_output_not_marked",
        False,
        'variable "a" {\n  sensitive = true\n  default   = "x"\n}\n'
        'locals {\n  c = { d = var.a, e = "y" }\n}\noutput "b" {\n  value = local.c.e\n}',
    ),
]

VPC = 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
SUBNET = """resource "aws_subnet" "%s" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "%s"
}
"""
TABLE = """resource "aws_dynamodb_table" "orders" {
  name     = "orders"
  hash_key = "id"
  attribute {
    name = "%s"
    type = "S"
  }
  %s
}
"""
SECOND_RANGE = """resource "aws_vpc_ipv4_cidr_block_association" "second" {
  vpc_id     = aws_vpc.main.id
  cidr_block = %s
}
"""

AWS_CASES = [
    ("dynamodb_key_attribute_mismatch", True, TABLE % ("identifier", "")),
    ("dynamodb_key_attribute_mismatch", False, TABLE % ("id", "")),
    ("dynamodb_key_attribute_mismatch", False, TABLE % ("${var.key}", "")),
    (
        "dynamodb_key_attribute_mismatch",
        True,
        TABLE % ("id", 'attribute {\n    name = "status"\n    type = "S"\n  }'),
    ),
    (
        "dynamodb_key_attribute_mismatch",
        False,
        TABLE
        % (
            "id",
            'attribute {\n    name = "status"\n    type = "S"\n  }\n'
            '  global_secondary_index {\n    name = "s"\n    hash_key = "status"\n'
            '    projection_type = "ALL"\n  }',
        ),
    ),
    (
        "dynamodb_key_attribute_mismatch",
        False,
        TABLE
        % (
            "id",
            'attribute {\n    name = "status"\n    type = "S"\n  }\n'
            '  dynamic "global_secondary_index" {\n    for_each = var.indexes\n'
            '    content {\n      name = "s"\n      hash_key = "status"\n    }\n  }',
        ),
    ),
    ("subnet_range_conflict", True, VPC + SUBNET % ("a", "192.168.1.0/24")),
    ("subnet_range_conflict", False, VPC + SUBNET % ("a", "10.0.1.0/24")),
    (
        "subnet_range_conflict",
        False,
        VPC + SECOND_RANGE % '"192.168.0.0/16"' + SUBNET % ("a", "192.168.1.0/24"),
    ),
    (
        "subnet_range_conflict",
        False,
        VPC + SECOND_RANGE % "var.range" + SUBNET % ("a", "192.168.1.0/24"),
    ),
    (
        "subnet_range_conflict",
        True,
        VPC + SUBNET % ("a", "10.0.1.0/24") + SUBNET % ("b", "10.0.1.128/25"),
    ),
    (
        "subnet_range_conflict",
        False,
        VPC + SUBNET % ("a", "10.0.1.0/24") + SUBNET % ("b", "10.0.2.0/24"),
    ),
    (
        "subnet_range_conflict",
        False,
        VPC
        + SUBNET % ("a", "10.0.1.0/24")
        + (SUBNET % ("b", "10.0.1.0/24")).replace("vpc_id  ", "count = var.b ? 1 : 0\n  vpc_id  "),
    ),
    ("aws_limit_exceeded", True, 'resource "aws_lambda_function" "a" {\n  timeout = 5000\n}'),
    ("aws_limit_exceeded", False, 'resource "aws_lambda_function" "a" {\n  timeout = 900\n}'),
    (
        "aws_limit_exceeded",
        True,
        'resource "aws_db_instance" "a" {\n  backup_retention_period = 90\n}',
    ),
]


def _rules(kb: KnowledgeBase, tmp_path: Path, files: dict[str, str]) -> set[str]:
    for path, content in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(content)
    changed = [ChangedFile(path=path, head_content=text.encode()) for path, text in files.items()]
    options = RunOptions(repo_dir=str(tmp_path))
    return {finding.rule_name for finding in run(changed, kb, default_rules(), options).findings}


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


@pytest.mark.parametrize(("rule", "reported", "source"), [*TERRAFORM_CASES, *AWS_CASES])
def test_what_is_refused_is_reported(
    kb: KnowledgeBase, tmp_path: Path, rule: str, reported: bool, source: str
) -> None:
    assert (rule in _rules(kb, tmp_path, {"main.tf": source + "\n"})) is reported


def test_a_sensitive_output_of_a_called_module_is_accepted(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    secret = 'resource "random_password" "a" {\n  length = 20\n}\n'
    output = 'output "password" {\n  value = random_password.a.result\n}\n'
    call = 'module "secret" {\n  source = "../secret"\n}\n'
    called = {"secret/main.tf": secret + output, "live/main.tf": call}
    assert "sensitive_output_not_marked" not in _rules(kb, tmp_path / "called", called)
    assert "sensitive_output_not_marked" in _rules(
        kb, tmp_path / "root", {"live/main.tf": secret + output}
    )


def test_a_removed_function_is_accepted_where_terraform_still_had_it(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    source = 'locals {\n  a = map("b", 1)\n}\nterraform {\n  required_version = "~> 0.12"\n}\n'
    assert "unknown_function_call" not in _rules(kb, tmp_path, {"main.tf": source})


def test_modules_that_read_each_other_are_not_a_cycle(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = """module "network" {
  source = "example/network/aws"
  peer   = module.cluster.name
}

module "cluster" {
  source = "example/cluster/aws"
  subnet = module.network.subnet
}
"""
    assert "dependency_cycle" not in _rules(kb, tmp_path, {"main.tf": source})


def test_a_cycle_across_files_is_reported_once(kb: KnowledgeBase, tmp_path: Path) -> None:
    files = {"a.tf": "locals {\n  a = local.b\n}\n", "b.tf": "locals {\n  b = local.a\n}\n"}
    for path, content in files.items():
        (tmp_path / path).write_text(content)
    changed = [ChangedFile(path=path, head_content=text.encode()) for path, text in files.items()]
    findings = run(changed, kb, default_rules(), RunOptions(repo_dir=str(tmp_path))).findings
    cycles = [(f.file, f.resource) for f in findings if f.rule_name == "dependency_cycle"]
    assert cycles == [("a.tf", "local.a")]


def test_a_number_written_with_a_template_directive_is_left_alone(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    """The value is a string that is not known yet. Reading its text stopped the whole scan."""
    source = (
        'resource "aws_db_instance" "main" {\n'
        '  allocated_storage = "%{ if var.large }200%{ else }20%{ endif }"\n'
        '  instance_class    = "db.t4g.micro"\n}\n'
        'resource "aws_db_instance" "wrong" {\n'
        '  allocated_storage = "twenty"\n'
        '  instance_class    = "db.t4g.micro"\n}\n'
    )
    assert "invalid_argument_type" in _rules(kb, tmp_path, {"main.tf": source})
