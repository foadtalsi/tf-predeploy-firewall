"""The Terraform language itself, written in a way it refuses, beside what it accepts.

Every verdict is the one `terraform validate` 1.14.3 gave to the same text.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import load as load_schema

REFUSED = [
    (
        "terraform_block_refused",
        """\
ource "random_pet" "a" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variables "a" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
local {
  a = 1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
outputs "a" {
  value=1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" "b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
locals "a" {
  b=1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
data "aws_region" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a.b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "1a" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
output "a.b" {
  value=1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
}
output "a" {
  value=1
  description=var.x
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "source" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "count" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  required=true
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  default=var.b
}
variable "b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  default=lower("A")
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  description="${local.b}"
}
locals {
  b=1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  validation {
   condition = var.a != ""
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  validation {
   condition = true
   error_message="Must be set."
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  count=1
  for_each=toset(["a"])
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  count=-1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  count="many"
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  count=true
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  count=null
}
""",
    ),
    (
        "expression_refused",
        """\
resource "random_pet" "a" {
  count=1
  prefix=count.idx
}
""",
    ),
    (
        "expression_refused",
        """\
resource "random_pet" "a" {
  for_each=toset(["a"])
  prefix=each.name
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  for_each=toset([1])
}
""",
    ),
    (
        "expression_refused",
        """\
resource "random_pet" "a" {
  prefix=self.id
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  depends_on=random_pet.b
}
resource "random_pet" "b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  depends_on=[random_pet.b.id == "a"]
}
resource "random_pet" "b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  prevent_destruction=true
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  prevent_destroy=true
}
lifecycle {
  create_before_destroy=true
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  ignore_changes=[prefixx]
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  ignore_changes=[all]
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle = {
  prevent_destroy=true
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  precondition {
  condition=true
  }
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  replace_triggered_by=[var.x]
}
}
variable "x" {
}
""",
    ),
    (
        "expression_refused",
        """\
resource "random_pet" "a" {
  lifecycle {
  precondition {
  condition=self.id != ""
  error_message="x"
  }
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  provisioner "local-exe" {
  command="x"
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  provisioner "local-exec" {
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command=var.x
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  provisioner "remote-exec" {
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  provisioner "file" {
  source="a"
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
moved {
  from=random_pet.b
}
resource "random_pet" "a" {

}
""",
    ),
    (
        "terraform_block_refused",
        """\
moved {
  from="random_pet.b"
  to="random_pet.a"
}
resource "random_pet" "a" {

}
""",
    ),
    (
        "terraform_block_refused",
        """\
import {
  to=random_pet.a
}
resource "random_pet" "a" {

}
""",
    ),
    (
        "terraform_block_refused",
        """\
import {
  to="random_pet.a"
  id="a"
}
resource "random_pet" "a" {

}
""",
    ),
    (
        "terraform_block_refused",
        """\
check "a" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "aws_security_group" "a" {
  dynamic "ingress" {
   for_each=[1]
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "aws_security_group" "a" {
  dynamic "ingress" {
   content {
  from_port=1
  to_port=1
  protocol="tcp"
}
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "a" {
  dynamic "lifecycle" {
  for_each=[1]
  content {
  prevent_destroy=true
}
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "aws_security_group" "a" {
  dynamic "ingress" {
   for_each=[1]
   enabled=true
   content {
  from_port=1
  to_port=1
  protocol="tcp"
}
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
}
provider "random" {
  alias=var.x
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
}
terraform {
  required_version=var.x
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random="hashicorp/random"
  }
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="latest"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random", version="^3.0" }
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
terraform {
  required_provider {
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="https://registry.terraform.io/hashicorp/random" }
  }
}
""",
    ),
    (
        "expression_refused",
        """\
variable "x" {
  type=bool
}
output "a" {
  value=var.x ? [1] : { b=1 }
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value="yes" ? 1 : 2
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value="a" + "b"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=!"abc"
}
""",
    ),
    (
        "unknown_object_key",
        """\
locals {
  m={ a=1 }
}
output "a" {
  value=local.m.b
}
""",
    ),
    (
        "unknown_object_key",
        """\
locals {
  m={ a=1 }
}
output "a" {
  value=local.m["b"]
}
""",
    ),
    (
        "attribute_misread",
        """\
variable "o" {
  type=object({ a=string })
}
output "a" {
  value=var.o.b
}
""",
    ),
    (
        "attribute_misread",
        """\
variable "o" {
  type=string
}
output "a" {
  value=var.o.b
}
""",
    ),
    (
        "attribute_misread",
        """\
variable "o" {
  type=list(object({ a=string }))
}
output "a" {
  value=var.o.a
}
""",
    ),
    (
        "attribute_misread",
        """\
variable "o" {
  type=list(object({ a=string }))
}
output "a" {
  value=var.o[0].b
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value={ for x in ["a"] : x }
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=[ for x in 5 : x ]
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=path.modul
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=terraform.env
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command="${local.x}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command="${random_pet.b.id}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="1.x"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version=">= 1.0 < 2.0"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="*"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version=">= 1.0,"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="=> 1.0"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="==1.14.3"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="> 1.0-"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version=">= 1.0 || >= 2"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="^1.0"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_version="~ 1.0"
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version="v3.0" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version="3.x" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version="latest" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version=">= 3.0.0.0" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random/x/y"
  version="3" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashi corp/random"
  version="3" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="./random"
  version="3" }
}
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/terraform-provider-random"
  version="3" }
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
resource "random_pet" "-a" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
module "a.b" {
  source="./x"
}
""",
    ),
    (
        "terraform_block_refused",
        """\
output "a" {
  value=1
  postcondition {
  condition=true
  error_message="Xx."
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
data "archive_file" "a" {
  type="zip"
  output_path="a"
  source_file="b"
  lifecycle {
  prevent_destroy=true
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
data "http" "a" {
  url="a"
  count=1
  for_each={}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
module "a" {
  source="./x"
  lifecycle {
  prevent_destroy=true
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  count=1.5
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  count=[1]
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  default="${path.module}/a"
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  default=[local.x]
}
locals {
  x=1
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "a" {
  sensitive=var.b
}
variable "b" {
}
""",
    ),
    (
        "terraform_block_refused",
        """\
variable "b" {
}
output "a" {
  value=1
  sensitive=var.b
}
""",
    ),
    (
        "invalid_version_constraint",
        """\
terraform {
  required_providers {
  random={ source="hashicorp/random", versions="3" }
  }
}
""",
    ),
    (
        "terraform_block_refused",
        """\
locals {
  a {
  b=1
}
}
""",
    ),
    (
        "terraform_block_refused",
        """\
terraform {
  required_providers {
}
  required_providers {
}
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=true ? [1] : "a"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=true ? [] : {}
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=1 ? 1 : 2
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=[] ? 1 : 2
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=true && "x"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=[1]+[2]
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value="a" > 1
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=-"a"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value="x-${[1]}"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value="x-${{a=1}}"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value="x-${null}"
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=[for k,v in "abc" : v]
}
""",
    ),
    (
        "expression_refused",
        """\
output "a" {
  value=[for v in [1] : v if 5]
}
""",
    ),
]

ACCEPTED = [
    """\
variable "a" {
  validation {
   condition = length(var.a)
   error_message="Must be set."
  }
}
""",
    """\
resource "random_pet" "a" {
  count=length(random_pet.b.id)
}
resource "random_pet" "b" {
}
""",
    """\
resource "random_pet" "a" {
  for_each={ a=1, a=2 }
}
""",
    """\
resource "random_pet" "a" {
  prefix=random_pet.a.id
}
""",
    """\
resource "random_pet" "a" {
  depends_on=["random_pet.b"]
}
resource "random_pet" "b" {
}
""",
    """\
variable "x" {
}
resource "random_pet" "a" {
  depends_on=[var.x]
}
""",
    """\
resource "random_pet" "a" {
  lifecycle {
  ignore_changes=["prefix"]
}
}
""",
    """\
resource "random_pet" "a" {
  lifecycle {
  replace_triggered_by=[random_pet.b]
}
}
resource "random_pet" "b" {
}
""",
    """\
resource "random_pet" "a" {
  provisioner "local-exec" {
    when       = destroy
    on_failure = continue
    command    = "x"
  }
}
""",
    """\
resource "random_pet" "a" {
  provisioner "local-exec" {
  when="destroy"
  command="x"
}
}
""",
    """\
moved {
  from=random_id.b
  to=random_pet.a
}
resource "random_pet" "a" {

}
""",
    """\
moved {
  from=random_pet.a
  to=random_pet.a
}
resource "random_pet" "a" {

}
""",
    """\
moved {
  from=random_pet.b
  to=random_pet.a
}
resource "random_pet" "a" {

}
resource "random_pet" "b" {
}
""",
    """\
import {
  to=random_pet.zz
  id="a"
}
resource "random_pet" "a" {

}
""",
    """\
removed {
  from=random_pet.a
}
resource "random_pet" "a" {

}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command="${path.module}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command="${terraform.workspace}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  for_each=toset(["a"])
provisioner "local-exec" {
  when=destroy
  command="${each.key}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command="${self.id}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  provisioner "local-exec" {
  when=destroy
  command="${timestamp()}"
}
}
locals {
  x=1
}
resource "random_pet" "b" {
}
""",
    """\
terraform {
  required_version=">= 1.0"
}
""",
    """\
terraform {
  required_version=">=1.0, <2"
}
""",
    """\
terraform {
  required_version="v1.14.3"
}
""",
    """\
terraform {
  required_version=">= v1.0"
}
""",
    """\
terraform {
  required_version="~> 1"
}
""",
    """\
terraform {
  required_version="= 1.14.3"
}
""",
    """\
terraform {
  required_version="!= 1.0"
}
""",
    """\
terraform {
  required_version="1.14.3+x"
}
""",
    """\
terraform {
  required_version=">=01.0"
}
""",
    """\
terraform {
  required_version=">= 1.0.0.0"
}
""",
    """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version=">= 3.0" }
}
}
""",
    """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version=">=3,<9" }
}
}
""",
    """\
terraform {
  required_providers {
  random={ source="hashicorp/random"
  version=">= 03.1" }
}
}
""",
    """\
terraform {
  required_providers {
  random={ source="random"
  version=">= 3.0" }
}
}
""",
    """\
terraform {
  required_providers {
  random={ source="registry.terraform.io/hashicorp/random"
  version=">= 3.0" }
}
}
""",
    """\
terraform {
  required_providers {
  random={ source="Hashicorp/Random"
  version=">= 3.0" }
}
}
""",
    """\
resource "random_pet" "_a" {
}
""",
    """\
resource "random_pet" "é" {
}
""",
    """\
variable "a" {
  ephemeral=true
}
""",
    """\
output "a" {
  value=1
  ephemeral=false
}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  count="2"
}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  count=var.x
}
""",
    """\
variable "a" {
  default=1+1
}
""",
    """\
variable "a" {
  description=5
}
""",
    """\
variable "a" {
  nullable="true"
}
""",
    """\
import {
  to=random_pet.a
  id="${var.x}"
}
variable "x" {
  default="a"
}
resource "random_pet" "a" {

}
""",
    """\
import {
  for_each={}
  to=random_pet.a
  id=each.key
}
variable "x" {
  default="a"
}
resource "random_pet" "a" {

}
""",
    """\
removed {
  from=random_pet.b
  lifecycle {
  destroy=false
}
}
""",
    """\
moved {
  from=random_pet.b[0]
  to=random_pet.a
}
variable "x" {
  default="a"
}
resource "random_pet" "a" {

}
""",
    """\
variable "x" {
  default="a"
}
resource "random_pet" "a" {
  connection {
  host=self.id
}
}
""",
    """\
output "a" {
  value=true ? [1] : ["a","b"]
}
""",
    """\
output "a" {
  value=true ? [1] : null
}
""",
    """\
output "a" {
  value=true ? {} : { a=1 }
}
""",
    """\
output "a" {
  value=true ? { b=1 } : { a=1 }
}
""",
    """\
output "a" {
  value=true ? toset(["a"]) : []
}
""",
    """\
output "a" {
  value=true ? 1 : "a"
}
""",
    """\
output "a" {
  value="true" ? 1 : 2
}
""",
    """\
output "a" {
  value=true ? [{ a=1 }] : [{ b=1 }]
}
""",
    """\
output "a" {
  value="5"+1
}
""",
    """\
output "a" {
  value=[] == ""
}
""",
    """\
output "a" {
  value="${[1]}"
}
""",
]

JUDGES = {rule for rule, _ in REFUSED}


def _rules_that_speak(folder: Path, source: str) -> set[str]:
    (folder / "main.tf").write_text(source)
    changed = [ChangedFile(path="main.tf", head_content=source.encode())]
    options = RunOptions(repo_dir=str(folder))
    findings = run(changed, load_schema(), default_rules(), options).findings
    return {finding.rule_name for finding in findings}


@pytest.mark.parametrize(("rule", "source"), REFUSED)
def test_what_terraform_refuses_is_reported(rule: str, source: str, tmp_path: Path) -> None:
    assert rule in _rules_that_speak(tmp_path, source)


@pytest.mark.parametrize("source", ACCEPTED)
def test_what_terraform_accepts_is_not_reported(source: str, tmp_path: Path) -> None:
    assert not JUDGES & _rules_that_speak(tmp_path, source)


def test_a_backend_cannot_read_a_variable(tmp_path: Path) -> None:
    source = 'variable "x" {\n}\nterraform {\n  backend "s3" {\n    bucket = var.x\n  }\n}\n'
    assert "backend_refused" in _rules_that_speak(tmp_path, source)
