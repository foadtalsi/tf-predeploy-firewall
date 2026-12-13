# Configurations terraform validate accepts and the AWS API rejects at apply time.

variable "method" {}
variable "ttl" {}
variable "headers" {}
variable "bus" {}
variable "level" {}
variable "nightly" {}
variable "enable_mfa" {}
variable "env" {}
variable "waf_log_group_name" {}

data "aws_caller_identity" "current" {}

# --- rds_static_parameter_applied_immediately ---------------------------------

resource "aws_db_parameter_group" "pg_bad_1" {
  name   = "pg-bad-1"
  family = "postgres16"
  parameter {
    name  = "shared_preload_libraries"
    value = "pg_stat_statements"
  }
}

resource "aws_db_parameter_group" "pg_bad_2" {
  name   = "pg-bad-2"
  family = "postgres16"
  parameter {
    name  = "rds.logical_replication"
    value = "1"
  }
}

resource "aws_db_parameter_group" "pg_bad_3" {
  name   = "pg-bad-3"
  family = "postgres15"
  parameter {
    name  = "log_min_duration_statement"
    value = "500"
  }
  parameter {
    name  = "max_wal_senders"
    value = "20"
  }
}

resource "aws_rds_cluster_parameter_group" "pg_bad_4" {
  name   = "pg-bad-4"
  family = "aurora-postgresql16"
  parameter {
    name         = "shared_preload_libraries"
    value        = "pg_stat_statements,pg_cron"
    apply_method = "immediate"
  }
}

resource "aws_db_parameter_group" "pg_bad_5" {
  name   = "pg-bad-5"
  family = "mysql8.0"
  parameter {
    name  = "performance_schema"
    value = "1"
  }
}

resource "aws_db_parameter_group" "pg_ok_1" {
  name   = "pg-ok-1"
  family = "postgres16"
  parameter {
    name         = "shared_preload_libraries"
    value        = "pg_stat_statements"
    apply_method = "pending-reboot"
  }
}

resource "aws_db_parameter_group" "pg_ok_2" {
  name   = "pg-ok-2"
  family = "postgres16"
  parameter {
    name  = "log_min_duration_statement"
    value = "500"
  }
}

resource "aws_db_parameter_group" "pg_ok_3" {
  name   = "pg-ok-3"
  family = "postgres16"
  parameter {
    name         = "shared_preload_libraries"
    value        = "pg_stat_statements"
    apply_method = var.method
  }
}

# --- s3_infrequent_access_transition_too_early --------------------------------

locals {
  archive_rules = {
    uploads    = { ia_days = 30, expire_days = 90 }
    quarantine = { ia_days = 7, expire_days = 30 }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_bad_1" {
  bucket = "lc-bad-1"
  rule {
    id     = "ia"
    status = "Enabled"
    filter {}
    transition {
      days          = 7
      storage_class = "STANDARD_IA"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_bad_2" {
  bucket = "lc-bad-2"
  rule {
    id     = "onezone"
    status = "Enabled"
    filter {}
    transition {
      days          = 14
      storage_class = "ONEZONE_IA"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_bad_3" {
  bucket = "lc-bad-3"
  rule {
    id     = "noncurrent"
    status = "Enabled"
    filter {}
    noncurrent_version_transition {
      noncurrent_days = 10
      storage_class   = "STANDARD_IA"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_bad_4" {
  for_each = local.archive_rules
  bucket   = each.key

  dynamic "rule" {
    for_each = [local.archive_rules[each.key]]
    iterator = archive
    content {
      id     = "archive"
      status = "Enabled"
      filter {}
      transition {
        days          = archive.value.ia_days
        storage_class = "STANDARD_IA"
      }
      expiration {
        days = archive.value.expire_days
      }
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_bad_5" {
  bucket = "lc-bad-5"
  rule {
    id     = "two-steps"
    status = "Enabled"
    filter {}
    transition {
      days          = 15
      storage_class = "STANDARD_IA"
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_ok_1" {
  bucket = "lc-ok-1"
  rule {
    id     = "ia"
    status = "Enabled"
    filter {}
    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_ok_2" {
  bucket = "lc-ok-2"
  rule {
    id     = "glacier"
    status = "Enabled"
    filter {}
    transition {
      days          = 1
      storage_class = "GLACIER"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "lc_ok_3" {
  bucket = "lc-ok-3"
  rule {
    id     = "tiering"
    status = "Enabled"
    filter {}
    transition {
      days          = 0
      storage_class = "INTELLIGENT_TIERING"
    }
  }
}

# --- cloudfront_cache_key_with_caching_disabled --------------------------------

resource "aws_cloudfront_cache_policy" "cp_bad_1" {
  name        = "cp-bad-1"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 0
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "none"
    }
    headers_config {
      header_behavior = "whitelist"
      headers {
        items = ["Authorization"]
      }
    }
    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_bad_2" {
  name        = "cp-bad-2"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 0
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "all"
    }
    headers_config {
      header_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_bad_3" {
  name        = "cp-bad-3"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 0
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "none"
    }
    headers_config {
      header_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "all"
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_bad_4" {
  name        = "cp-bad-4"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 0
  parameters_in_cache_key_and_forwarded_to_origin {
    enable_accept_encoding_gzip = true
    cookies_config {
      cookie_behavior = "none"
    }
    headers_config {
      header_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_bad_5" {
  name        = "cp-bad-5"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 0
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "none"
    }
    headers_config {
      header_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "whitelist"
      query_strings {
        items = ["page"]
      }
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_ok_1" {
  name        = "cp-ok-1"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = 0
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "none"
    }
    headers_config {
      header_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_ok_2" {
  name        = "cp-ok-2"
  min_ttl     = 0
  default_ttl = 60
  max_ttl     = 3600
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "none"
    }
    headers_config {
      header_behavior = "whitelist"
      headers {
        items = ["Authorization"]
      }
    }
    query_strings_config {
      query_string_behavior = "all"
    }
  }
}

resource "aws_cloudfront_cache_policy" "cp_ok_3" {
  name        = "cp-ok-3"
  min_ttl     = 0
  default_ttl = 0
  max_ttl     = var.ttl
  parameters_in_cache_key_and_forwarded_to_origin {
    cookies_config {
      cookie_behavior = "all"
    }
    headers_config {
      header_behavior = "none"
    }
    query_strings_config {
      query_string_behavior = "none"
    }
  }
}

# --- cloudfront_origin_request_policy_authorization -----------------------------

resource "aws_cloudfront_origin_request_policy" "orp_bad_1" {
  name = "orp-bad-1"
  cookies_config {
    cookie_behavior = "none"
  }
  headers_config {
    header_behavior = "whitelist"
    headers {
      items = ["Authorization"]
    }
  }
  query_strings_config {
    query_string_behavior = "none"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_bad_2" {
  name = "orp-bad-2"
  cookies_config {
    cookie_behavior = "none"
  }
  headers_config {
    header_behavior = "whitelist"
    headers {
      items = ["authorization", "Accept"]
    }
  }
  query_strings_config {
    query_string_behavior = "all"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_bad_3" {
  name = "orp-bad-3"
  cookies_config {
    cookie_behavior = "all"
  }
  headers_config {
    header_behavior = "whitelist"
    headers {
      items = ["Content-Type", "Authorization", "Origin"]
    }
  }
  query_strings_config {
    query_string_behavior = "all"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_bad_4" {
  name = "orp-bad-4"
  cookies_config {
    cookie_behavior = "whitelist"
    cookies {
      items = ["session"]
    }
  }
  headers_config {
    header_behavior = "allViewerAndWhitelistCloudFront"
    headers {
      items = ["CloudFront-Viewer-Country", "Authorization"]
    }
  }
  query_strings_config {
    query_string_behavior = "none"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_bad_5" {
  name = "orp-bad-5"
  cookies_config {
    cookie_behavior = "none"
  }
  headers_config {
    header_behavior = "whitelist"
    headers {
      items = ["AUTHORIZATION"]
    }
  }
  query_strings_config {
    query_string_behavior = "none"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_ok_1" {
  name = "orp-ok-1"
  cookies_config {
    cookie_behavior = "all"
  }
  headers_config {
    header_behavior = "whitelist"
    headers {
      items = ["Accept", "Origin", "Referer"]
    }
  }
  query_strings_config {
    query_string_behavior = "all"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_ok_2" {
  name = "orp-ok-2"
  cookies_config {
    cookie_behavior = "all"
  }
  headers_config {
    header_behavior = "allViewer"
  }
  query_strings_config {
    query_string_behavior = "all"
  }
}

resource "aws_cloudfront_origin_request_policy" "orp_ok_3" {
  name = "orp-ok-3"
  cookies_config {
    cookie_behavior = "none"
  }
  headers_config {
    header_behavior = "whitelist"
    headers {
      items = var.headers
    }
  }
  query_strings_config {
    query_string_behavior = "none"
  }
}

# --- eventbridge_schedule_on_custom_bus ----------------------------------------

resource "aws_cloudwatch_event_bus" "orders" {
  name = "orders"
}

locals {
  jobs = {
    nightly_export = { schedule = "cron(0 2 * * ? *)" }
    order_placed   = { pattern = "{\"source\":[\"orders\"]}" }
  }
}

resource "aws_cloudwatch_event_rule" "ev_bad_1" {
  name                = "ev-bad-1"
  event_bus_name      = aws_cloudwatch_event_bus.orders.name
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_rule" "ev_bad_2" {
  name                = "ev-bad-2"
  event_bus_name      = "orders"
  schedule_expression = "cron(0 6 * * ? *)"
}

resource "aws_cloudwatch_event_rule" "ev_bad_3" {
  for_each            = local.jobs
  name                = each.key
  event_bus_name      = aws_cloudwatch_event_bus.orders.name
  schedule_expression = try(each.value.schedule, null)
  event_pattern       = try(each.value.pattern, null)
}

resource "aws_cloudwatch_event_rule" "ev_bad_4" {
  name                = "ev-bad-4"
  event_bus_name      = aws_cloudwatch_event_bus.orders.arn
  schedule_expression = "rate(1 hour)"
}

resource "aws_cloudwatch_event_rule" "ev_bad_5" {
  name                = "ev-bad-5"
  event_bus_name      = aws_cloudwatch_event_bus.orders.name
  schedule_expression = var.nightly ? "cron(0 3 * * ? *)" : null
  event_pattern       = var.nightly ? null : "{\"source\":[\"orders\"]}"
}

resource "aws_cloudwatch_event_rule" "ev_ok_1" {
  name                = "ev-ok-1"
  event_bus_name      = "default"
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_rule" "ev_ok_2" {
  name                = "ev-ok-2"
  schedule_expression = "cron(0 6 * * ? *)"
}

resource "aws_cloudwatch_event_rule" "ev_ok_3" {
  name           = "ev-ok-3"
  event_bus_name = aws_cloudwatch_event_bus.orders.name
  event_pattern  = "{\"source\":[\"orders\"]}"
}

resource "aws_cloudwatch_event_rule" "ev_ok_4" {
  name                = "ev-ok-4"
  event_bus_name      = var.bus
  schedule_expression = "rate(1 day)"
}

# --- sns_raw_delivery_unsupported_protocol -------------------------------------

resource "aws_sns_topic_subscription" "sub_bad_1" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "lambda"
  endpoint             = "arn:aws:lambda:eu-west-3:123456789012:function:notify"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_bad_2" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "email"
  endpoint             = "ops@example.com"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_bad_3" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "email-json"
  endpoint             = "ops@example.com"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_bad_4" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "sms"
  endpoint             = "+33600000000"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_bad_5" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "application"
  endpoint             = "arn:aws:sns:eu-west-3:123456789012:endpoint/APNS/app/1"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_ok_1" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "sqs"
  endpoint             = "arn:aws:sqs:eu-west-3:123456789012:orders"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_ok_2" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "https"
  endpoint             = "https://hooks.example.com/sns"
  raw_message_delivery = true
}

resource "aws_sns_topic_subscription" "sub_ok_3" {
  topic_arn            = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol             = "lambda"
  endpoint             = "arn:aws:lambda:eu-west-3:123456789012:function:notify"
  raw_message_delivery = false
}

resource "aws_sns_topic_subscription" "sub_ok_4" {
  topic_arn             = "arn:aws:sns:eu-west-3:123456789012:events"
  protocol              = "firehose"
  endpoint              = "arn:aws:firehose:eu-west-3:123456789012:deliverystream/events"
  subscription_role_arn = "arn:aws:iam::123456789012:role/sns-firehose"
  raw_message_delivery  = true
}

# --- apigatewayv2_http_stage_execution_logging ------------------------------------

resource "aws_apigatewayv2_api" "http_api" {
  name          = "http-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_api" "http_api_two" {
  name          = "http-api-two"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_api" "ws_api" {
  name                       = "ws-api"
  protocol_type              = "WEBSOCKET"
  route_selection_expression = "$request.body.action"
}

resource "aws_apigatewayv2_stage" "st_bad_1" {
  api_id      = aws_apigatewayv2_api.http_api.id
  name        = "st-bad-1"
  auto_deploy = true
  default_route_settings {
    logging_level          = "INFO"
    throttling_rate_limit  = 100
    throttling_burst_limit = 200
  }
}

resource "aws_apigatewayv2_stage" "st_bad_2" {
  api_id = aws_apigatewayv2_api.http_api.id
  name   = "st-bad-2"
  default_route_settings {
    logging_level = "ERROR"
  }
}

resource "aws_apigatewayv2_stage" "st_bad_3" {
  api_id = aws_apigatewayv2_api.http_api.id
  name   = "st-bad-3"
  default_route_settings {
    data_trace_enabled = true
  }
}

resource "aws_apigatewayv2_stage" "st_bad_4" {
  api_id = aws_apigatewayv2_api.http_api_two.id
  name   = "st-bad-4"
  route_settings {
    route_key     = "POST /orders"
    logging_level = "INFO"
  }
}

resource "aws_apigatewayv2_stage" "st_bad_5" {
  api_id = aws_apigatewayv2_api.http_api_two.id
  name   = "st-bad-5"
  route_settings {
    route_key          = "GET /orders"
    data_trace_enabled = true
  }
}

resource "aws_apigatewayv2_stage" "st_ok_1" {
  api_id = aws_apigatewayv2_api.ws_api.id
  name   = "st-ok-1"
  default_route_settings {
    logging_level      = "INFO"
    data_trace_enabled = true
  }
}

resource "aws_apigatewayv2_stage" "st_ok_2" {
  api_id = aws_apigatewayv2_api.http_api.id
  name   = "st-ok-2"
  default_route_settings {
    detailed_metrics_enabled = true
    throttling_rate_limit    = 100
    throttling_burst_limit   = 200
  }
}

resource "aws_apigatewayv2_stage" "st_ok_3" {
  api_id = aws_apigatewayv2_api.http_api.id
  name   = "st-ok-3"
  default_route_settings {
    logging_level = var.level
  }
}

# --- cloudtrail_prefix_outside_bucket_policy --------------------------------------

resource "aws_s3_bucket" "trail_a" {
  bucket = "trail-a"
}

resource "aws_s3_bucket" "trail_b" {
  bucket = "trail-b"
}

resource "aws_s3_bucket" "trail_c" {
  bucket = "trail-c"
}

resource "aws_s3_bucket" "trail_d" {
  bucket = "trail-d"
}

resource "aws_s3_bucket" "trail_e" {
  bucket = "trail-e"
}

resource "aws_s3_bucket" "trail_f" {
  bucket = "trail-f"
}

resource "aws_s3_bucket" "trail_g" {
  bucket = "trail-g"
}

resource "aws_s3_bucket" "trail_h" {
  bucket = "trail-h"
}

data "aws_iam_policy_document" "trail_a" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail_a.arn]
  }
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_a.arn}/AWSLogs/*"]
  }
}

resource "aws_s3_bucket_policy" "trail_a" {
  bucket = aws_s3_bucket.trail_a.id
  policy = data.aws_iam_policy_document.trail_a.json
}

resource "aws_cloudtrail" "ct_bad_1" {
  name           = "ct-bad-1"
  s3_bucket_name = aws_s3_bucket.trail_a.id
  s3_key_prefix  = "trail"
}

resource "aws_s3_bucket_policy" "trail_b" {
  bucket = aws_s3_bucket.trail_b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.trail_b.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
    }]
  })
}

resource "aws_cloudtrail" "ct_bad_2" {
  name           = "ct-bad-2"
  s3_bucket_name = aws_s3_bucket.trail_b.id
  s3_key_prefix  = "logs"
}

resource "aws_s3_bucket_policy" "trail_c" {
  bucket = aws_s3_bucket.trail_c.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = ["s3:PutObject"]
      Resource  = ["arn:aws:s3:::trail-c/AWSLogs/123456789012/*"]
    }]
  })
}

resource "aws_cloudtrail" "ct_bad_3" {
  name           = "ct-bad-3"
  s3_bucket_name = aws_s3_bucket.trail_c.id
  s3_key_prefix  = "audit"
}

data "aws_iam_policy_document" "trail_d" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_d.arn}/other/AWSLogs/*"]
  }
}

resource "aws_s3_bucket_policy" "trail_d" {
  bucket = aws_s3_bucket.trail_d.id
  policy = data.aws_iam_policy_document.trail_d.json
}

resource "aws_cloudtrail" "ct_bad_4" {
  name           = "ct-bad-4"
  s3_bucket_name = aws_s3_bucket.trail_d.id
  s3_key_prefix  = "ct"
}

data "aws_iam_policy_document" "trail_e" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions = ["s3:PutObject"]
    resources = [
      aws_s3_bucket.trail_e.arn,
      "${aws_s3_bucket.trail_e.arn}/AWSLogs/*",
    ]
  }
}

resource "aws_s3_bucket_policy" "trail_e" {
  bucket = aws_s3_bucket.trail_e.id
  policy = data.aws_iam_policy_document.trail_e.json
}

resource "aws_cloudtrail" "ct_bad_5" {
  name           = "ct-bad-5"
  s3_bucket_name = aws_s3_bucket.trail_e.id
  s3_key_prefix  = "org"
}

data "aws_iam_policy_document" "trail_f" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_f.arn}/trail/AWSLogs/*"]
  }
}

resource "aws_s3_bucket_policy" "trail_f" {
  bucket = aws_s3_bucket.trail_f.id
  policy = data.aws_iam_policy_document.trail_f.json
}

resource "aws_cloudtrail" "ct_ok_1" {
  name           = "ct-ok-1"
  s3_bucket_name = aws_s3_bucket.trail_f.id
  s3_key_prefix  = "trail"
}

data "aws_iam_policy_document" "trail_g" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_g.arn}/AWSLogs/*"]
  }
}

resource "aws_s3_bucket_policy" "trail_g" {
  bucket = aws_s3_bucket.trail_g.id
  policy = data.aws_iam_policy_document.trail_g.json
}

resource "aws_cloudtrail" "ct_ok_2" {
  name           = "ct-ok-2"
  s3_bucket_name = aws_s3_bucket.trail_g.id
}

data "aws_iam_policy_document" "trail_h" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_h.arn}/*"]
  }
}

resource "aws_s3_bucket_policy" "trail_h" {
  bucket = aws_s3_bucket.trail_h.id
  policy = data.aws_iam_policy_document.trail_h.json
}

resource "aws_cloudtrail" "ct_ok_3" {
  name           = "ct-ok-3"
  s3_bucket_name = aws_s3_bucket.trail_h.id
  s3_key_prefix  = "trail"
}

# --- cognito_mfa_without_factor -------------------------------------------------

resource "aws_cognito_user_pool" "mfa_bad_1" {
  name              = "mfa-bad-1"
  mfa_configuration = "ON"
}

resource "aws_cognito_user_pool" "mfa_bad_2" {
  name              = "mfa-bad-2"
  mfa_configuration = "OPTIONAL"
}

resource "aws_cognito_user_pool" "mfa_bad_3" {
  name              = "mfa-bad-3"
  mfa_configuration = var.enable_mfa ? "ON" : "OFF"
}

resource "aws_cognito_user_pool" "mfa_bad_4" {
  name              = "mfa-bad-4"
  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = false
  }
}

resource "aws_cognito_user_pool" "mfa_bad_5" {
  name              = "mfa-bad-5"
  mfa_configuration = "OPTIONAL"
  email_configuration {
    email_sending_account = "COGNITO_DEFAULT"
  }
}

resource "aws_cognito_user_pool" "mfa_ok_1" {
  name              = "mfa-ok-1"
  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = true
  }
}

resource "aws_cognito_user_pool" "mfa_ok_2" {
  name              = "mfa-ok-2"
  mfa_configuration = "OPTIONAL"
  sms_configuration {
    external_id    = "mfa-ok-2"
    sns_caller_arn = "arn:aws:iam::123456789012:role/cognito-sms"
  }
}

resource "aws_cognito_user_pool" "mfa_ok_3" {
  name              = "mfa-ok-3"
  mfa_configuration = "OFF"
}

# --- waf_cw_logging_missing_resource_policy (log group prefix) ---------------------

resource "aws_cloudwatch_log_group" "waf_bad_1" {
  name = "waf-logs"
}

resource "aws_cloudwatch_log_group" "waf_bad_2" {
  name = "/aws/waf/regional"
}

resource "aws_cloudwatch_log_group" "waf_bad_3" {
  name = "app-${var.env}-waf"
}

resource "aws_cloudwatch_log_group" "waf_bad_4" {
  name = "aws-waf-log-app"
}

resource "aws_cloudwatch_log_group" "waf_bad_5" {
  name = "wafv2-logs-${var.env}"
}

resource "aws_cloudwatch_log_group" "waf_ok_1" {
  name = "aws-waf-logs-app"
}

resource "aws_cloudwatch_log_group" "waf_ok_2" {
  name = "aws-waf-logs-${var.env}"
}

resource "aws_cloudwatch_log_group" "waf_ok_3" {
  name = var.waf_log_group_name
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_bad_1" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/a/1"
  log_destination_configs = [aws_cloudwatch_log_group.waf_bad_1.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_bad_2" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/b/2"
  log_destination_configs = [aws_cloudwatch_log_group.waf_bad_2.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_bad_3" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/c/3"
  log_destination_configs = [aws_cloudwatch_log_group.waf_bad_3.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_bad_4" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/d/4"
  log_destination_configs = [aws_cloudwatch_log_group.waf_bad_4.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_bad_5" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/e/5"
  log_destination_configs = [aws_cloudwatch_log_group.waf_bad_5.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_ok_1" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/f/6"
  log_destination_configs = [aws_cloudwatch_log_group.waf_ok_1.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_ok_2" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/g/7"
  log_destination_configs = [aws_cloudwatch_log_group.waf_ok_2.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "wl_ok_3" {
  resource_arn            = "arn:aws:wafv2:eu-west-3:123456789012:regional/webacl/h/8"
  log_destination_configs = [aws_cloudwatch_log_group.waf_ok_3.arn]
}
