"""A count or a for_each made from a value that exists only once the resource is created.

Every verdict is the one `terraform plan` 1.14.3 gave to the same files.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import load as load_schema

PLAN_FAILS: list[dict[str, str]] = [
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = "a-${random_id.a.hex}"
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x == "a-b" ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = "${random_id.a.hex}-a"
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x == "" ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.a.hex
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x == "" ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.a.hex
}
""",
        "m/main.tf": """\
variable "x" {
  default = null
}
resource "random_pet" "p" {
  count = var.x == null ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.m[*].hex
}
""",
        "m/main.tf": """\
variable "x" {
  type = set(string)
}
resource "random_pet" "p" {
  for_each = var.x
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = [random_id.a.hex]
}
""",
        "m/main.tf": """\
variable "x" {
  type = list(string)
}
resource "random_pet" "p" {
  for_each = toset(var.x)
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.a.hex
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = try(length(var.x), 0) > 0 ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.m[*].hex
}
""",
        "m/main.tf": """\
variable "x" {
  type = list(string)
}
resource "random_pet" "p" {
  count = length(compact(var.x))
}
""",
    },
    {
        "main.tf": """\
module "m" {
  source = "./m"
}
resource "random_pet" "p" {
  for_each = toset(module.m.ids)
}
""",
        "m/main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
output "ids" {
  value = random_id.m[*].hex
}
""",
    },
    {
        "main.tf": """\
module "m" {
  source = "./m"
}
resource "random_pet" "p" {
  count = module.m.id != "" ? 1 : 0
}
""",
        "m/main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
output "id" {
  value = random_id.a.hex
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=length(random_id.b.hex)
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=random_id.b.hex == "a" ? 1 : 0
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  for_each=toset([random_id.b.hex])
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  for_each={ (random_id.b.hex)=1 }
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  for_each=toset(local.x)
}
locals {
  x=[random_id.b.hex]
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=random_id.b.hex != null ? 1 : 0
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=random_id.b.id == null ? 1 : 0
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  for_each=toset(compact([random_id.b.hex]))
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=length(compact([random_id.b.hex]))
}
"""
    },
    {
        "main.tf": """\
resource "random_password" "p" {
  length=8
}
resource "random_pet" "a" {
  for_each=toset([random_password.p.result])
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  count=2
  byte_length=2
}
resource "random_pet" "a" {
  for_each=toset(random_id.b[*].hex)
}
"""
    },
]

PLAN_WORKS: list[dict[str, str]] = [
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = "a-${random_id.a.hex}"
}
""",
        "m/main.tf": """\
variable "x" {
  default = null
}
resource "random_pet" "p" {
  count = var.x == null ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = "a-${random_id.a.hex}"
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x == "" ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = "${random_id.a.hex}-a"
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x != null ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = lower(random_id.a.hex)
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x != null ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = jsonencode({ a = random_id.a.hex })
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x != "" ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = join(",", random_id.m[*].hex)
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x != null ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.a.hex
}
""",
        "m/main.tf": """\
variable "x" {
  default = null
}
resource "random_pet" "p" {
  count = (var.x == null ? null : null) == null ? 1 : 0
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
locals {
  n = "a-${random_id.a.hex}"
}
resource "random_pet" "p" {
  count = local.n != null ? 1 : 0
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.m[*].hex
}
""",
        "m/main.tf": """\
variable "x" {
  default = null
}
resource "random_pet" "p" {
  count = var.x == null ? 0 : 1
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.a.byte_length
}
""",
        "m/main.tf": """\
variable "x" {

}
resource "random_pet" "p" {
  count = var.x
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = random_id.m[*].hex
}
""",
        "m/main.tf": """\
variable "x" {
  type = list(string)
}
resource "random_pet" "p" {
  count = length(var.x)
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = { a = random_id.a.hex }
}
""",
        "m/main.tf": """\
variable "x" {
  type = map(string)
}
resource "random_pet" "p" {
  for_each = var.x
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
module "m" {
  source = "./m"
  x = [random_id.a.hex]
}
""",
        "m/main.tf": """\
variable "x" {
  type = set(string)
}
resource "random_pet" "p" {
  count = length(var.x)
}
""",
    },
    {
        "main.tf": """\
module "m" {
  source = "./m"
}
resource "random_pet" "p" {
  count = length(module.m.ids)
}
""",
        "m/main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
output "ids" {
  value = random_id.m[*].hex
}
""",
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
variable "c" {
  type = bool
  default = false
}
resource "random_pet" "p" {
  count = var.c && random_id.a.hex != "" ? 1 : 0
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
variable "c" {
  type = bool
  default = true
}
resource "random_pet" "p" {
  count = var.c || random_id.a.hex != "" ? 1 : 0
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "a" {
  byte_length = 2
}
resource "random_id" "m" {
  count = 2
  byte_length = 2
}
variable "c" {
  type = bool
  default = false
}
resource "random_pet" "p" {
  for_each = var.c ? toset([random_id.a.hex]) : toset([])
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  for_each={ a=random_id.b.hex }
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=length([random_id.b.hex])
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  count=random_id.b.byte_length
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  byte_length=2
}
resource "random_pet" "a" {
  for_each={ for i, v in [random_id.b] : i => v }
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  for_each=toset(["x"])
  byte_length=2
}
resource "random_pet" "a" {
  for_each=random_id.b
}
"""
    },
    {
        "main.tf": """\
resource "random_id" "b" {
  count=2
  byte_length=2
}
resource "random_pet" "a" {
  count=length(random_id.b[*].hex)
}
"""
    },
    {
        "main.tf": """\
resource "random_pet" "a" {
  for_each={ 1="a" }
}
"""
    },
]


def _is_reported(folder: Path, files: dict[str, str]) -> bool:
    for name, text in files.items():
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(text)
    changed = [ChangedFile(path=name, head_content=text.encode()) for name, text in files.items()]
    options = RunOptions(repo_dir=str(folder))
    findings = run(changed, load_schema(), default_rules(), options).findings
    return any(finding.rule_name == "known_after_apply" for finding in findings)


@pytest.mark.parametrize("files", PLAN_FAILS)
def test_a_first_plan_that_fails_is_reported(files: dict[str, str], tmp_path: Path) -> None:
    assert _is_reported(tmp_path, files)


@pytest.mark.parametrize("files", PLAN_WORKS)
def test_a_plan_that_works_is_not_reported(files: dict[str, str], tmp_path: Path) -> None:
    assert not _is_reported(tmp_path, files)


def test_what_the_provider_computes_during_the_plan_is_known(tmp_path: Path) -> None:
    source = """\
resource "aws_acm_certificate" "main" {
  domain_name       = "example.com"
  validation_method = "DNS"
}

resource "aws_route53_record" "validation" {
  for_each = { for o in aws_acm_certificate.main.domain_validation_options : o.domain_name => o }
  name     = each.value.resource_record_name
  records  = [each.value.resource_record_value]
  type     = each.value.resource_record_type
  ttl      = 60
  zone_id  = "Z1"
}
"""
    assert not _is_reported(tmp_path, {"main.tf": source})
