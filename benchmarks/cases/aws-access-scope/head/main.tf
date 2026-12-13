# Access granted wider than the configuration around it intends.

variable "prefix" {}

data "aws_caller_identity" "current" {}

# --- iam_privilege_escalation_wildcard_roles ------------------------------------------

data "aws_iam_policy_document" "esc_bad_1" {
  statement {
    actions   = ["iam:*"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/app-*"]
  }
}

resource "aws_iam_role_policy" "esc_bad_2" {
  role = "deployer"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
      Resource = "arn:aws:iam::123456789012:role/*"
    }]
  })
}

resource "aws_iam_policy" "esc_bad_3" {
  name = "esc-bad-3"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:Put*"
      Resource = "*"
    }]
  })
}

data "aws_iam_policy_document" "esc_bad_4" {
  statement {
    actions   = ["iam:UpdateAssumeRolePolicy", "iam:GetRole"]
    resources = ["arn:aws:iam::123456789012:role/${var.prefix}-*"]
  }
}

resource "aws_iam_policy" "esc_bad_5" {
  name = "esc-bad-5"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]
      Resource = "arn:aws:iam::123456789012:policy/app-*"
    }]
  })
}

data "aws_iam_policy_document" "esc_ok_1" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::123456789012:role/app-*"]
  }
}

data "aws_iam_policy_document" "esc_ok_2" {
  statement {
    actions   = ["iam:AttachRolePolicy"]
    resources = ["arn:aws:iam::123456789012:role/app-*"]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
    }
  }
}

data "aws_iam_policy_document" "esc_ok_3" {
  statement {
    actions   = ["iam:AttachRolePolicy", "iam:PutRolePolicy"]
    resources = ["arn:aws:iam::123456789012:role/app-worker"]
  }
}

data "aws_iam_policy_document" "esc_ok_4" {
  statement {
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = ["arn:aws:iam::123456789012:role/*"]
  }
}

data "aws_iam_policy_document" "esc_ok_5" {
  statement {
    actions   = ["iam:Get*", "iam:List*"]
    resources = ["*"]
  }
}

# --- apigatewayv2_route_without_authorizer ---------------------------------------------

resource "aws_cognito_user_pool" "customers" {
  name = "customers"
}

resource "aws_apigatewayv2_api" "shop" {
  name          = "shop"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.shop.id
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  name             = "jwt"
  jwt_configuration {
    audience = ["shop"]
    issuer   = "https://cognito-idp.eu-west-3.amazonaws.com/${aws_cognito_user_pool.customers.id}"
  }
}

locals {
  services = {
    orders = { route = "orders" }
    admin  = { route = "admin" }
    login  = { route = "login" }
  }
  public_services = {
    health = { route = "health" }
    signup = { route = "signup" }
  }
}

resource "aws_apigatewayv2_route" "rt_bad_1" {
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "POST /orders"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_bad_2" {
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "ANY /{proxy+}"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_bad_3" {
  api_id             = aws_apigatewayv2_api.shop.id
  route_key          = "DELETE /users/{id}"
  authorization_type = "NONE"
  target             = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_bad_4" {
  for_each  = local.services
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "ANY /${each.value.route}"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_bad_5" {
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "PUT /settings"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_ok_1" {
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "POST /webhooks/stripe"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_ok_2" {
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "GET /orders"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_ok_3" {
  api_id             = aws_apigatewayv2_api.shop.id
  route_key          = "POST /orders"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
  target             = "integrations/abc"
}

resource "aws_apigatewayv2_route" "rt_ok_4" {
  for_each  = local.public_services
  api_id    = aws_apigatewayv2_api.shop.id
  route_key = "ANY /${each.value.route}"
  target    = "integrations/abc"
}

# --- cognito_user_writable_privilege_attribute -----------------------------------------

resource "aws_cognito_user_pool" "cu_bad_1" {
  name = "cu-bad-1"
  schema {
    name                = "role"
    attribute_data_type = "String"
    mutable             = true
  }
}

resource "aws_cognito_user_pool_client" "cu_bad_1" {
  name         = "web"
  user_pool_id = aws_cognito_user_pool.cu_bad_1.id
}

resource "aws_cognito_user_pool" "cu_bad_2" {
  name = "cu-bad-2"
  schema {
    name                = "tenant_id"
    attribute_data_type = "String"
  }
}

resource "aws_cognito_user_pool_client" "cu_bad_2" {
  name             = "web"
  user_pool_id     = aws_cognito_user_pool.cu_bad_2.id
  write_attributes = ["email", "custom:tenant_id"]
}

resource "aws_cognito_user_pool" "cu_bad_3" {
  name = "cu-bad-3"
  schema {
    name                = "is_admin"
    attribute_data_type = "Boolean"
    mutable             = true
  }
}

resource "aws_cognito_user_pool_client" "cu_bad_3" {
  name         = "mobile"
  user_pool_id = aws_cognito_user_pool.cu_bad_3.id
}

resource "aws_cognito_user_pool" "cu_bad_4" {
  name = "cu-bad-4"
  schema {
    name                = "groups"
    attribute_data_type = "String"
  }
}

resource "aws_cognito_user_pool_client" "cu_bad_4" {
  name         = "web"
  user_pool_id = aws_cognito_user_pool.cu_bad_4.id
}

resource "aws_cognito_user_pool" "cu_bad_5" {
  name = "cu-bad-5"
  admin_create_user_config {
    allow_admin_create_user_only = true
  }
  schema {
    name                = "plan"
    attribute_data_type = "String"
  }
}

resource "aws_cognito_user_pool_client" "cu_bad_5" {
  name             = "web"
  user_pool_id     = aws_cognito_user_pool.cu_bad_5.id
  write_attributes = ["custom:plan"]
}

resource "aws_cognito_user_pool" "cu_ok_1" {
  name = "cu-ok-1"
  schema {
    name                = "role"
    attribute_data_type = "String"
    mutable             = false
  }
}

resource "aws_cognito_user_pool_client" "cu_ok_1" {
  name         = "web"
  user_pool_id = aws_cognito_user_pool.cu_ok_1.id
}

resource "aws_cognito_user_pool" "cu_ok_2" {
  name = "cu-ok-2"
  schema {
    name                = "role"
    attribute_data_type = "String"
  }
}

resource "aws_cognito_user_pool_client" "cu_ok_2" {
  name             = "web"
  user_pool_id     = aws_cognito_user_pool.cu_ok_2.id
  write_attributes = ["email", "name"]
}

resource "aws_cognito_user_pool" "cu_ok_3" {
  name = "cu-ok-3"
  schema {
    name                = "favourite_colour"
    attribute_data_type = "String"
  }
}

resource "aws_cognito_user_pool_client" "cu_ok_3" {
  name         = "web"
  user_pool_id = aws_cognito_user_pool.cu_ok_3.id
}

resource "aws_cognito_user_pool" "cu_ok_4" {
  name = "cu-ok-4"
  schema {
    name                = "tenant"
    attribute_data_type = "String"
  }
}

# --- cloudfront_origin_http_only ------------------------------------------------------

resource "aws_cloudfront_distribution" "http_bad_1" {
  enabled = true
  origin {
    domain_name = "alb-1.eu-west-3.elb.amazonaws.com"
    origin_id   = "alb"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "http_bad_2" {
  enabled = true
  origin {
    domain_name = "api.internal.example.com"
    origin_id   = "api"
    custom_origin_config {
      http_port              = 8080
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id         = "api"
    viewer_protocol_policy   = "https-only"
    allowed_methods          = ["GET", "HEAD"]
    cached_methods           = ["GET", "HEAD"]
    origin_request_policy_id = "216adef6-5c7f-47e4-b989-5492eafa07d3"
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "http_bad_3" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  origin {
    domain_name = "backend.example.com"
    origin_id   = "backend"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    target_origin_id       = "backend"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "http_bad_4" {
  enabled = true
  origin {
    domain_name = "media.example.com"
    origin_id   = "media"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "media"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "http_bad_5" {
  enabled = true
  origin {
    domain_name = "legacy.example.com"
    origin_id   = "legacy"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "legacy"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_s3_bucket_website_configuration" "site" {
  bucket = "site"
  index_document {
    suffix = "index.html"
  }
}

resource "aws_cloudfront_distribution" "http_ok_1" {
  enabled = true
  origin {
    domain_name = "alb-2.eu-west-3.elb.amazonaws.com"
    origin_id   = "alb"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "http_ok_2" {
  enabled = true
  origin {
    domain_name = aws_s3_bucket_website_configuration.site.website_endpoint
    origin_id   = "website"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "website"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "http_ok_3" {
  enabled = true
  origin {
    domain_name = "app.example.com"
    origin_id   = "app"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "match-viewer"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    target_origin_id       = "app"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

# --- iam_write_access_to_cloudtrail_bucket ------------------------------------------

resource "aws_s3_bucket" "audit" {
  bucket = "audit"
}

resource "aws_s3_bucket" "data" {
  bucket = "data"
}

resource "aws_s3_bucket" "shared" {
  for_each = toset(["uploads", "exports", "trail"])
  bucket   = each.key
}

resource "aws_cloudtrail" "main" {
  name           = "main"
  s3_bucket_name = aws_s3_bucket.audit.id
}

resource "aws_cloudtrail" "org" {
  name           = "org"
  s3_bucket_name = aws_s3_bucket.shared["trail"].id
}

data "aws_iam_policy_document" "tw_bad_1" {
  statement {
    actions   = ["s3:*"]
    resources = ["${aws_s3_bucket.audit.arn}/*"]
  }
}

resource "aws_iam_role_policy" "tw_bad_2" {
  role = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:DeleteObject"]
      Resource = "${aws_s3_bucket.audit.arn}/*"
    }]
  })
}

data "aws_iam_policy_document" "tw_bad_3" {
  statement {
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = [for bucket in aws_s3_bucket.shared : "${bucket.arn}/*"]
  }
}

resource "aws_iam_policy" "tw_bad_4" {
  name = "tw-bad-4"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:Delete*"
      Resource = "${aws_s3_bucket.shared["trail"].arn}/*"
    }]
  })
}

data "aws_iam_policy_document" "tw_bad_5" {
  statement {
    actions   = ["s3:PutBucketPolicy", "s3:GetBucketPolicy"]
    resources = [aws_s3_bucket.audit.arn]
  }
}

data "aws_iam_policy_document" "tw_ok_1" {
  statement {
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"]
  }
}

data "aws_iam_policy_document" "tw_ok_2" {
  statement {
    actions   = ["s3:*"]
    resources = ["${aws_s3_bucket.data.arn}/*"]
  }
}

data "aws_iam_policy_document" "tw_ok_3" {
  statement {
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = [for key, bucket in aws_s3_bucket.shared : "${bucket.arn}/*" if key != "trail"]
  }
}

data "aws_iam_policy_document" "tw_ok_4" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/AWSLogs/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:eu-west-3:123456789012:trail/main"]
    }
  }
}

# --- service_principal_without_source_condition --------------------------------------

data "aws_iam_policy_document" "sp_bad_1" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sns:Publish"]
    resources = ["arn:aws:sns:eu-west-3:123456789012:alerts"]
  }
}

data "aws_iam_policy_document" "sp_bad_2" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }
    actions   = ["sqs:SendMessage"]
    resources = ["arn:aws:sqs:eu-west-3:123456789012:uploads"]
  }
}

resource "aws_lambda_permission" "sp_bad_3" {
  statement_id  = "s3"
  action        = "lambda:InvokeFunction"
  function_name = "resize"
  principal     = "s3.amazonaws.com"
}

resource "aws_sns_topic_policy" "sp_bad_4" {
  arn = "arn:aws:sns:eu-west-3:123456789012:events"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = "arn:aws:sns:eu-west-3:123456789012:events"
    }]
  })
}

resource "aws_lambda_permission" "sp_bad_5" {
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  function_name = "nightly"
  principal     = "events.amazonaws.com"
}

data "aws_iam_policy_document" "sp_ok_1" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sns:Publish"]
    resources = ["arn:aws:sns:eu-west-3:123456789012:alerts"]
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:events:eu-west-3:123456789012:rule/alerts"]
    }
  }
}

resource "aws_lambda_permission" "sp_ok_2" {
  statement_id  = "s3"
  action        = "lambda:InvokeFunction"
  function_name = "resize"
  principal     = "s3.amazonaws.com"
  source_arn    = "arn:aws:s3:::uploads"
}

data "aws_iam_policy_document" "sp_ok_3" {
  statement {
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:root"]
    }
    actions   = ["sns:Publish"]
    resources = ["arn:aws:sns:eu-west-3:123456789012:alerts"]
  }
}

data "aws_iam_policy_document" "sp_ok_4" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
  }
}
