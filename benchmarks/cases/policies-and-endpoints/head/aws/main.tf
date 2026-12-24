data "aws_iam_policy_document" "trust_nobody" {
  statement {
    actions = ["sts:AssumeRole"]
  }
}

data "aws_iam_policy_document" "trust_lambda" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "trusts_nobody" {
  name               = "trusts-nobody"
  assume_role_policy = data.aws_iam_policy_document.trust_nobody.json
}

resource "aws_iam_role" "trusts_lambda" {
  name               = "trusts-lambda"
  assume_role_policy = data.aws_iam_policy_document.trust_lambda.json
}

resource "aws_iam_role_policy" "names_someone" {
  name = "names-someone"
  role = aws_iam_role.trusts_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::acme-orders/*"
    }]
  })
}

resource "aws_iam_role_policy" "reads_orders" {
  name = "reads-orders"
  role = aws_iam_role.trusts_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::acme-orders/*"
    }]
  })
}

resource "aws_sns_topic_policy" "admits_nobody" {
  arn    = "arn:aws:sns:eu-west-1:482915637204:orders"
  policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "sns:Publish",
        "Resource": "arn:aws:sns:eu-west-1:482915637204:orders"
      }]
    }
  EOF
}

resource "aws_sns_topic_policy" "written_elsewhere" {
  arn = "arn:aws:sns:eu-west-1:482915637204:invoices"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [merge(var.publisher, { Effect = "Allow", Action = "sns:Publish" })]
  })
}

variable "publisher" {
  type = any
}

resource "aws_vpc" "without_names" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_vpc" "with_names" {
  cidr_block           = "10.1.0.0/16"
  enable_dns_hostnames = true
}

resource "aws_vpc_endpoint" "names_refused" {
  vpc_id              = aws_vpc.without_names.id
  service_name        = "com.amazonaws.eu-west-1.sqs"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "names_accepted" {
  vpc_id              = aws_vpc.with_names.id
  service_name        = "com.amazonaws.eu-west-1.sqs"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "routed_by_nobody" {
  vpc_id       = aws_vpc.with_names.id
  service_name = "com.amazonaws.eu-west-1.s3"
}

resource "aws_vpc_endpoint" "routed" {
  vpc_id          = aws_vpc.with_names.id
  service_name    = "com.amazonaws.eu-west-1.s3"
  route_table_ids = ["rtb-0a1b2c3d4e5f60718"]
}

resource "aws_vpc_endpoint" "routed_by_association" {
  vpc_id       = aws_vpc.with_names.id
  service_name = "com.amazonaws.eu-west-1.dynamodb"
}

resource "aws_vpc_endpoint_route_table_association" "dynamodb" {
  route_table_id  = "rtb-0a1b2c3d4e5f60718"
  vpc_endpoint_id = aws_vpc_endpoint.routed_by_association.id
}

resource "aws_flow_log" "of_nothing" {
  log_destination = "arn:aws:logs:eu-west-1:482915637204:log-group:flows"
  iam_role_arn    = "arn:aws:iam::482915637204:role/flows"
  traffic_type    = "ALL"
}

resource "aws_flow_log" "of_vpc" {
  vpc_id          = aws_vpc.with_names.id
  log_destination = "arn:aws:logs:eu-west-1:482915637204:log-group:flows"
  iam_role_arn    = "arn:aws:iam::482915637204:role/flows"
  traffic_type    = "ALL"
}

resource "aws_kms_key" "kept_too_long" {
  enable_key_rotation     = true
  deletion_window_in_days = 31
}

resource "aws_kms_key" "kept_a_month" {
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_iam_user_login_profile" "one_person" {
  user = "alice"
}
