resource "aws_cloudwatch_log_metric_filter" "unwatched" {
  name           = "root-sign-in"
  log_group_name = "trail"
  pattern        = "{ $.userIdentity.type = \"Root\" }"
  metric_transformation {
    name      = "RootSignIn"
    namespace = "Security"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "watched" {
  name           = "policy-changes"
  log_group_name = "trail"
  pattern        = "{ $.eventName = PutRolePolicy }"
  metric_transformation {
    name      = "PolicyChanges"
    namespace = "Security"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "policy_changes" {
  alarm_name          = "policy-changes"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "PolicyChanges"
  namespace           = "Security"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_actions       = [aws_sns_topic.operations.arn]
}

resource "aws_cloudwatch_metric_alarm" "misspelled" {
  alarm_name          = "root-sign-in"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "RootSignins"
  namespace           = "Security"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
}

resource "aws_sns_topic" "operations" {
  name              = "operations"
  kms_master_key_id = "alias/operations"
}

resource "aws_eip" "forgotten" {
  domain = "vpc"
}

resource "aws_eip" "gateway" {
  domain = "vpc"
}

resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.gateway.id
  subnet_id     = "subnet-0a1b2c3d4e5f60718"
}

resource "aws_security_group" "forgotten" {
  name_prefix = "forgotten-"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_security_group" "application" {
  name_prefix = "application-"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_security_group" "by_name" {
  name = "legacy-hosts"
}

resource "aws_instance" "legacy" {
  ami             = "ami-0a1b2c3d4e5f60718"
  instance_type   = "t3.micro"
  security_groups = ["legacy-hosts"]
}

resource "aws_instance" "given_key" {
  ami                    = "ami-0a1b2c3d4e5f60718"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.application.id]
  user_data              = <<-EOT
    #!/bin/sh
    export AWS_ACCESS_KEY_ID=replace_with_your_key
  EOT
}

resource "aws_instance" "with_profile" {
  ami                    = "ami-0a1b2c3d4e5f60718"
  instance_type          = "t3.micro"
  iam_instance_profile   = "application"
  vpc_security_group_ids = [aws_security_group.application.id]
  user_data              = <<-EOT
    #!/bin/sh
    # AWS_ACCESS_KEY_ID is never set: the instance profile gives the credentials.
    aws s3 cp s3://releases/application.tar.gz .
  EOT
}

resource "aws_iam_user_policy_attachment" "one_person" {
  user       = "camille"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_group_policy_attachment" "team" {
  group      = "auditors"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_s3_bucket_policy" "anyone_at_this_address" {
  bucket = "reports"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::reports/*"
      Condition = { IpAddress = { "aws:SourceIp" = "203.0.113.10/32" } }
    }]
  })
}

resource "aws_s3_bucket_policy" "one_organization" {
  bucket = "exports"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::exports/*"
      Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-a1b2c3d4e5" } }
    }]
  })
}

resource "aws_default_vpc" "default" {}

module "old_database" {
  source         = "terraform-aws-modules/rds/aws"
  version        = "6.10.0"
  engine         = "mariadb"
  engine_version = "10.5"
}

module "database" {
  source  = "terraform-aws-modules/rds/aws"
  version = "6.10.0"
  engine  = "postgres"
}

output "gateway_address" {
  value = aws_eip.gateway.public_ip
}
