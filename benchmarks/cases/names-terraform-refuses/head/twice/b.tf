resource "aws_sqs_queue" "orders" {
  name = "orders"
}

resource "aws_sns_topic" "invoices" {
  name = "invoices"
}

data "aws_region" "current" {}

locals {
  team = "sales"
}

output "team" {
  value = "sales"
}

module "queue" {
  source = "./queue"
  name   = "b"
}

resource "aws_sns_topic" "team" {
  name = "team"
}
