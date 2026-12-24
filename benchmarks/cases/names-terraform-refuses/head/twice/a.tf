resource "aws_sqs_queue" "orders" {
  name = "orders"
}

resource "aws_sns_topic" "orders" {
  name = "orders"
}

data "aws_region" "current" {}

locals {
  team = "shop"
}

output "team" {
  value = local.team
}

module "queue" {
  source = "./queue"
  name   = "a"
}
