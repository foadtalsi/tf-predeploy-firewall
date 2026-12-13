data "aws_caller_identity" "current" {}

locals {
  partition  = "aws"
  region     = "eu-west-3"
  account_id = data.aws_caller_identity.current.account_id
}

data "aws_iam_policy_document" "karpenter_launch" {
  statement {
    actions   = ["ec2:RunInstances"]
    resources = ["arn:${local.partition}:ec2:${local.region}:${local.account_id}:image/*"]
  }
}
