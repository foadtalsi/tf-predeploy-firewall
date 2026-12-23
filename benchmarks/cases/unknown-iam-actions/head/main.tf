resource "aws_iam_policy" "api_call_name" {
  name = "api-call-name"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "s3:ListObjects"], Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "misspelled_service" {
  name = "misspelled-service"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "dynamo:GetItem", Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "empty_pattern" {
  name = "empty-pattern"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:Read*"], Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "json_text" {
  name   = "json-text"
  policy = <<JSON
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": ["sqs:SendMessageBatch"], "Resource": "arn:aws:sqs:eu-west-1:493827165034:orders" }]
}
JSON
}

data "aws_iam_policy_document" "transactions" {
  statement {
    actions   = ["dynamodb:PutItem", "dynamodb:TransactWriteItems"]
    resources = ["arn:aws:dynamodb:eu-west-1:493827165034:table/orders"]
  }
}

resource "aws_iam_policy" "rare_actions" {
  name = "rare-actions"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["execute-api:Invoke", "ssmmessages:CreateDataChannel", "kafka-cluster:Connect", "SQS:SendMessage", "kms:generatedatakey"], Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "patterns" {
  name = "patterns"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:Get*", "ec2:Describe?*", "es:ESHttp*"], Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "computed" {
  name = "computed"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:${var.verb}Object", var.verb], Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "copied_from_aws" {
  name = "copied-from-aws"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:PutLogEventsBatch", "SNS:Receive"], Resource = "arn:aws:s3:::acme/*" }]
  })
}

resource "aws_iam_policy" "new_service" {
  name = "new-service"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["quantumledgerx:StartJob"], Resource = "arn:aws:s3:::acme/*" }]
  })
}

variable "verb" {
  type = string
}
