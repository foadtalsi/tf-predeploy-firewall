provider "aws" {
  regoin = "eu-west-3"
}

provider "azurerm" {
  features {}
  subscription_id = "7d4c1b52-0c52-4a35-9d0e-5e8f4d6e2a10"
}

data "aws_ami" "wrong_argument" {
  latest = true
  owners = ["amazon"]
}

data "aws_ami" "wrong_block" {
  most_recent = true
  owners      = ["amazon"]
  filters {
    name   = "name"
    values = ["al2023-*"]
  }
}

data "aws_subnet_ids" "removed_type" {
  vpc_id = "vpc-0a1"
}

data "aws_security_groupp" "misspelled_type" {
  name = "web"
}

data "aws_ami" "valid" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-*"]
  }
}

data "aws_iam_policy_document" "dynamic" {
  dynamic "statement" {
    for_each = ["sqs:SendMessage"]
    content {
      actions   = [statement.value]
      resources = ["arn:aws:sqs:eu-west-3:172025368201:orders"]
    }
  }
}

module "vpc_wrong_input" {
  source            = "terraform-aws-modules/vpc/aws"
  version           = "~> 5.0"
  enable_natgateway = true
}

module "vpc_wrong_output" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"
}

output "subnets" {
  value = module.vpc_wrong_output.private_subnet_ids
}

module "bucket_wrong_input" {
  source      = "terraform-aws-modules/s3-bucket/aws"
  version     = "4.1.0"
  bucket_name = "shop-reports-9f2"
}

module "vpc_valid" {
  source             = "terraform-aws-modules/vpc/aws"
  version            = "~> 5.0"
  enable_nat_gateway = true
}

output "valid_subnets" {
  value = module.vpc_valid.private_subnets
}

module "vpc_latest" {
  source                      = "terraform-aws-modules/vpc/aws"
  setting_of_a_future_release = true
}

module "unlisted" {
  source   = "example-corp/vpc/aws"
  version  = "~> 5.0"
  anything = true
}
