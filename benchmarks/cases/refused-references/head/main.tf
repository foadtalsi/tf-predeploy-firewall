variable "bucket_arn" {
  type    = string
  default = ""
}

variable "protected" {
  type    = bool
  default = true
}

locals {
  servers = {
    small = { size = 1 }
    large = { size = 2, disk = 3 }
  }
}

resource "terraform_data" "counted" {
  count = 1
}

resource "terraform_data" "single" {}

output "counted" {
  value = terraform_data.counted.id
}

output "single" {
  value = terraform_data.single[0].id
}

output "counted_read_well" {
  value = terraform_data.counted[0].id
}

output "all_of_them" {
  value = terraform_data.counted[*].id
}

output "nothing" {
  sensitive = true
}

resource "terraform_data" "server" {
  for_each = local.servers
  input    = each.value.disk
}

resource "terraform_data" "server_with_default" {
  for_each = local.servers
  input    = try(each.value.disk, 0)
}

moved {
  from = terraform_data.first
  to   = terraform_data.sngle
}

moved {
  from = terraform_data.second
  to   = terraform_data.single
}

resource "terraform_data" "quoted" {
  input = "terraform_data.single.id"
}

resource "terraform_data" "read" {
  input = terraform_data.single.id

  lifecycle {
    prevent_destroy = true
  }
}

resource "terraform_data" "protected" {
  lifecycle {
    prevent_destroy = var.protected
  }
}

data "aws_iam_policy_document" "may_be_empty" {
  statement {
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::first-bucket", var.bucket_arn != "" ? var.bucket_arn : ""]
  }
}

data "aws_iam_policy_document" "compact" {
  statement {
    actions   = ["s3:ListBucket"]
    resources = compact(["arn:aws:s3:::first-bucket", var.bucket_arn != "" ? var.bucket_arn : ""])
  }
}

resource "kubernetes_role" "logs" {
  metadata {
    name = "logs"
  }
  rule {
    api_groups = [""]
    resources  = ["pods/logs"]
    verbs      = ["get"]
  }
}

resource "kubernetes_role" "log" {
  metadata {
    name = "log"
  }
  rule {
    api_groups = [""]
    resources  = ["pods/log"]
    verbs      = ["get"]
  }
}

resource "aws_sqs_queue" "orders" {
  name = "orders"
}

data "aws_iam_policy_document" "by_name" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.orders.name]
  }
}

data "aws_iam_policy_document" "by_arn" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.orders.arn]
  }
}

data "aws_iam_policy_document" "outside" {
  effect = "Allow"
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.orders.arn]
  }
}

resource "terraform_data" "bare" {
  input = login-errors
}

resource "aws_sqs_queue_policy" "whole" {
  queue_url = aws_sqs_queue.orders
  policy    = data.aws_iam_policy_document.by_arn.json
}

resource "aws_sqs_queue_policy" "by_url" {
  queue_url = aws_sqs_queue.orders.url
  policy    = data.aws_iam_policy_document.by_arn.json
}

resource "aws_lambda_permission" "first" {
  function_name = "orders"
  statement_id  = "logs"
  action        = "lambda:InvokeFunction"
  principal     = "logs.amazonaws.com"
}

resource "aws_lambda_permission" "second" {
  function_name = "orders"
  statement_id  = "logs"
  action        = "lambda:InvokeFunction"
  principal     = "events.amazonaws.com"
}

resource "aws_lambda_permission" "third" {
  function_name = "orders"
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  principal     = "events.amazonaws.com"
}

provider "aws" {
  alias = "logs"
}

resource "aws_sqs_queue" "unknown_alias" {
  provider                = aws.log
  sqs_managed_sse_enabled = true
}

resource "aws_sqs_queue" "known_alias" {
  provider                = aws.logs
  sqs_managed_sse_enabled = true
}
