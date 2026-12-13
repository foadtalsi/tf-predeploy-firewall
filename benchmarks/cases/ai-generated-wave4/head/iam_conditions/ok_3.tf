locals {
  ami_partition = "aws"
  ami_region    = "eu-west-3"
}

data "aws_iam_policy_document" "karpenter_launch_ok" {
  statement {
    actions   = ["ec2:RunInstances"]
    resources = ["arn:${local.ami_partition}:ec2:${local.ami_region}::image/*"]
  }
}
