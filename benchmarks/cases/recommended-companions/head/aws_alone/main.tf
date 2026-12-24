resource "aws_secretsmanager_secret" "alone" {
  name = "alone"
}

resource "aws_wafv2_web_acl" "alone" {
  name  = "alone"
  scope = "REGIONAL"
  default_action {
    allow {}
  }
}

resource "aws_route53_zone" "alone" {
  name = "acme-shop.com"
}

resource "aws_route53_zone" "private" {
  name = "acme.internal"
  vpc {
    vpc_id = aws_vpc.alone.id
  }
}

resource "aws_vpc" "alone" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_s3_bucket" "alone" {
  bucket = "acme-reports"
}

resource "aws_api_gateway_method" "read" {
  rest_api_id   = "a1b2c3d4e5"
  resource_id   = "root"
  http_method   = "GET"
  authorization = "NONE"
}

resource "aws_api_gateway_method" "preflight" {
  rest_api_id   = "a1b2c3d4e5"
  resource_id   = "root"
  http_method   = "OPTIONS"
  authorization = "NONE"
}

resource "aws_lambda_permission" "anyone_from_rule" {
  action        = "lambda:InvokeFunction"
  function_name = "nightly"
  principal     = "*"
  source_arn    = "arn:aws:events:eu-west-1:111122223333:rule/nightly"
}

resource "aws_lambda_permission" "named_service" {
  action        = "lambda:InvokeFunction"
  function_name = "nightly"
  principal     = "events.amazonaws.com"
  source_arn    = "arn:aws:events:eu-west-1:111122223333:rule/nightly"
}
