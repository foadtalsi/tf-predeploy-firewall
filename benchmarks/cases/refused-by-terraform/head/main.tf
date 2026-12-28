terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "=> 3.0"
    }
  }

  backend "s3" {
    buckett = "states"
    key     = "orders.tfstate"
    region  = "eu-west-3"
  }
}

# Refused.
variable "wrong_type" {
  type = strng
}

variable "short_name" {
  type    = string
  default = "ab"

  validation {
    condition     = length(var.short_name) > 3
    error_message = "The name has at least 4 characters."
  }
}

variable "environment" {
  type    = string
  default = "dev"
}

locals {
  wrong_function_type  = join(",", "a")
  wrong_function_value = cidrsubnet("10.0.0.0/16", 20, 1)
  refused_expression   = "count: ${1 + "two"}"
}

resource "random_passwords" "plural" {
  length = 20
}

resource "aws_subnet" "each" {
  for_each   = toset([aws_vpc.main.id])
  vpc_id     = each.value
  cidr_block = "10.0.1.0/24"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_sqs_queue" "by_value" {
  provider = var.environment
  name     = "by-value"
}

resource "aws_sqs_queue" "bad_lifecycle" {
  name = "bad-lifecycle"

  lifecycle {
    create_before_destroy = true
    ignore_change         = [name]
  }
}

output "missing_file" {
  value = file("${path.module}/polcy.json")
}

output "misread" {
  value = aws_vpc.main.cidr_block.first
}

module "queue" {
  source = "./queue"
  size   = ["ten"]
}

module "buckets" {
  source = "./configured"
  count  = 2
}

# Valid, and alike.
variable "valid" {
  type    = string
  default = "orders"

  validation {
    condition     = length(var.valid) > 3
    error_message = "The name has at least 4 characters."
  }
}

resource "random_password" "valid" {
  length = 20
}

resource "aws_subnet" "valid" {
  for_each   = toset(["10.0.2.0/24"])
  vpc_id     = aws_vpc.main.id
  cidr_block = each.value
}

resource "aws_sqs_queue" "valid" {
  provider = aws
  name     = join(",", ["a"])

  lifecycle {
    prevent_destroy = true
  }
}

output "existing_file" {
  value = file("${path.module}/policy.json")
}

output "valid" {
  value = aws_vpc.main.cidr_block
}

module "valid" {
  source = "./queue"
  size   = "10"
}

module "one_bucket" {
  source = "./configured"
}
