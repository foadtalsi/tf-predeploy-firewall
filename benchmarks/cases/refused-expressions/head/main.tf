variable "names" {
  type    = list(string)
  default = ["a", "b"]
}

variable "retries" {
  type    = number
  default = "three"
}

variable "replicas" {
  type    = number
  default = "3"
}

variable "token" {
  type      = string
  sensitive = true
}

locals {
  lowered       = lowercase("ACME")
  upper_name    = upper("acme")
  first         = local.second
  second        = local.first
  third         = local.upper_name
  greeting      = "hello ${var.names[0]}"
  index_outside = count.index
}

resource "aws_iam_user" "listed" {
  for_each = var.names
  name     = each.value
}

resource "aws_iam_user" "set" {
  for_each = toset(var.names)
  name     = each.value
}

resource "aws_iam_user" "no_count" {
  name = "user-${count.index}"
}

resource "aws_iam_user" "counted" {
  count = 2
  name  = "user-${count.index}"
}

output "token" {
  value = var.token
}

output "token_marked" {
  value     = var.token
  sensitive = true
}
