# Wiring between AWS services that applies cleanly and then drops every event.

variable "key_policy" {}
variable "queue_policy" {}
variable "principal" {}

data "aws_caller_identity" "current" {}

# --- kms_key_policy_missing_service_principal --------------------------------------

data "aws_iam_policy_document" "key_root_only" {
  statement {
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }
}

resource "aws_kms_key" "root_only" {
  description = "Only the account may use this key"
  policy      = data.aws_iam_policy_document.key_root_only.json
}

resource "aws_kms_key" "default_policy" {
  description = "No policy: the default key policy"
}

resource "aws_kms_key" "services" {
  description = "Lets the delivering services use the key"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Effect = "Allow"
        Principal = {
          Service = ["cloudwatch.amazonaws.com", "events.amazonaws.com", "cloudfront.amazonaws.com"]
        }
        Action   = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_kms_key" "unknown_policy" {
  description = "Policy written elsewhere"
  policy      = var.key_policy
}

resource "aws_sns_topic" "kt_bad_1" {
  name              = "kt-bad-1"
  kms_master_key_id = aws_kms_key.root_only.arn
}

resource "aws_cloudwatch_metric_alarm" "kt_bad_1_errors" {
  alarm_name          = "errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 0
  alarm_actions       = [aws_sns_topic.kt_bad_1.arn]
}

resource "aws_sns_topic" "kt_bad_2" {
  name              = "kt-bad-2"
  kms_master_key_id = aws_kms_key.root_only.id
}

resource "aws_cloudwatch_event_rule" "kt_bad_2" {
  name          = "kt-bad-2"
  event_pattern = "{\"source\":[\"aws.ec2\"]}"
}

resource "aws_cloudwatch_event_target" "kt_bad_2" {
  rule = aws_cloudwatch_event_rule.kt_bad_2.name
  arn  = aws_sns_topic.kt_bad_2.arn
}

resource "aws_sqs_queue" "kq_bad_3" {
  name              = "kq-bad-3"
  kms_master_key_id = aws_kms_key.default_policy.arn
}

resource "aws_cloudwatch_event_target" "kq_bad_3" {
  rule = aws_cloudwatch_event_rule.kt_bad_2.name
  arn  = aws_sqs_queue.kq_bad_3.arn
}

resource "aws_sqs_queue" "kq_bad_4" {
  name              = "kq-bad-4"
  kms_master_key_id = "alias/aws/sqs"
}

resource "aws_sns_topic" "fanout" {
  name = "fanout"
}

resource "aws_sns_topic_subscription" "kq_bad_4" {
  topic_arn = aws_sns_topic.fanout.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.kq_bad_4.arn
}

resource "aws_s3_bucket" "assets" {
  bucket = "assets"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "kb_bad_5" {
  bucket = aws_s3_bucket.assets.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.root_only.arn
    }
  }
}

resource "aws_cloudfront_origin_access_control" "assets" {
  name                              = "assets"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_distribution" "assets" {
  enabled = true
  origin {
    domain_name              = aws_s3_bucket.assets.bucket_regional_domain_name
    origin_id                = "assets"
    origin_access_control_id = aws_cloudfront_origin_access_control.assets.id
  }
  default_cache_behavior {
    target_origin_id       = "assets"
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

resource "aws_sns_topic" "kt_bad_6" {
  name              = "kt-bad-6"
  kms_master_key_id = aws_kms_key.services.arn
}

resource "aws_db_event_subscription" "kt_bad_6" {
  name        = "kt-bad-6"
  sns_topic   = aws_sns_topic.kt_bad_6.arn
  source_type = "db-instance"
}

resource "aws_sns_topic" "kt_ok_1" {
  name              = "kt-ok-1"
  kms_master_key_id = aws_kms_key.services.arn
}

resource "aws_cloudwatch_metric_alarm" "kt_ok_1" {
  alarm_name          = "kt-ok-1"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 0
  alarm_actions       = [aws_sns_topic.kt_ok_1.arn]
  ok_actions          = [aws_sns_topic.kt_ok_1.arn]
}

resource "aws_sqs_queue" "kq_ok_2" {
  name              = "kq-ok-2"
  kms_master_key_id = aws_kms_key.root_only.arn
}

resource "aws_sns_topic" "kt_ok_3" {
  name              = "kt-ok-3"
  kms_master_key_id = aws_kms_key.unknown_policy.arn
}

resource "aws_cloudwatch_event_target" "kt_ok_3" {
  rule = aws_cloudwatch_event_rule.kt_bad_2.name
  arn  = aws_sns_topic.kt_ok_3.arn
}

resource "aws_sqs_queue" "kq_ok_4" {
  name                    = "kq-ok-4"
  sqs_managed_sse_enabled = true
}

resource "aws_cloudwatch_event_target" "kq_ok_4" {
  rule = aws_cloudwatch_event_rule.kt_bad_2.name
  arn  = aws_sqs_queue.kq_ok_4.arn
}

# --- queue_or_topic_policy_missing_publisher ---------------------------------------

resource "aws_cloudwatch_event_rule" "orders" {
  name          = "orders"
  event_pattern = "{\"source\":[\"orders\"]}"
}

resource "aws_sqs_queue" "q_bad_1" {
  name = "q-bad-1"
}

resource "aws_cloudwatch_event_target" "q_bad_1" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_sqs_queue.q_bad_1.arn
}

resource "aws_sqs_queue" "q_bad_2" {
  name = "q-bad-2"
}

data "aws_iam_policy_document" "q_bad_2" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.q_bad_2.arn]
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_sns_topic.fanout.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "q_bad_2" {
  queue_url = aws_sqs_queue.q_bad_2.id
  policy    = data.aws_iam_policy_document.q_bad_2.json
}

resource "aws_cloudwatch_event_target" "q_bad_2" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_sqs_queue.q_bad_2.arn
}

resource "aws_sqs_queue" "q_bad_3" {
  name = "q-bad-3"
}

resource "aws_s3_bucket" "uploads" {
  bucket = "uploads"
}

resource "aws_s3_bucket_notification" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  queue {
    queue_arn = aws_sqs_queue.q_bad_3.arn
    events    = ["s3:ObjectCreated:*"]
  }
}

resource "aws_sqs_queue" "q_bad_4" {
  name = "q-bad-4"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = "*"
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.orders.arn } }
    }]
  })
}

resource "aws_sns_topic_subscription" "q_bad_4" {
  topic_arn = aws_sns_topic.fanout.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.q_bad_4.arn
}

resource "aws_sns_topic" "t_bad_5" {
  name = "t-bad-5"
}

data "aws_iam_policy_document" "t_bad_5" {
  statement {
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:root"]
    }
    actions   = ["sns:*"]
    resources = [aws_sns_topic.t_bad_5.arn]
  }
}

resource "aws_sns_topic_policy" "t_bad_5" {
  arn    = aws_sns_topic.t_bad_5.arn
  policy = data.aws_iam_policy_document.t_bad_5.json
}

resource "aws_cloudwatch_event_target" "t_bad_5" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_sns_topic.t_bad_5.arn
}

resource "aws_sqs_queue" "q_ok_1" {
  name = "q-ok-1"
}

data "aws_iam_policy_document" "q_ok_1" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.q_ok_1.arn]
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.orders.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "q_ok_1" {
  queue_url = aws_sqs_queue.q_ok_1.id
  policy    = data.aws_iam_policy_document.q_ok_1.json
}

resource "aws_cloudwatch_event_target" "q_ok_1" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_sqs_queue.q_ok_1.arn
}

resource "aws_sns_topic" "t_ok_2" {
  name = "t-ok-2"
}

resource "aws_cloudwatch_metric_alarm" "t_ok_2" {
  alarm_name          = "t-ok-2"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 0
  alarm_actions       = [aws_sns_topic.t_ok_2.arn]
}

resource "aws_sqs_queue" "q_ok_3" {
  name = "q-ok-3"
}

resource "aws_sqs_queue_policy" "q_ok_3" {
  queue_url = aws_sqs_queue.q_ok_3.id
  policy    = var.queue_policy
}

resource "aws_cloudwatch_event_target" "q_ok_3" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_sqs_queue.q_ok_3.arn
}

resource "aws_sqs_queue" "q_ok_4" {
  for_each = toset(["billing", "shipping"])
  name     = each.key
}

data "aws_iam_policy_document" "q_ok_4" {
  for_each = aws_sqs_queue.q_ok_4
  statement {
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sqs:SendMessage"]
    resources = [each.value.arn]
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.orders.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "q_ok_4" {
  for_each  = aws_sqs_queue.q_ok_4
  queue_url = each.value.id
  policy    = data.aws_iam_policy_document.q_ok_4[each.key].json
}

resource "aws_cloudwatch_event_target" "q_ok_4" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_sqs_queue.q_ok_4["billing"].arn
}

# --- lambda_missing_invoke_permission -------------------------------------------------

resource "aws_lambda_function" "fn" {
  for_each      = toset(["a", "b", "c", "d", "e", "f", "g", "h"])
  function_name = "fn-${each.key}"
  role          = "arn:aws:iam::123456789012:role/fn"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "fn.zip"
}

resource "aws_cloudwatch_event_target" "lp_bad_1" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_lambda_function.fn["a"].arn
}

resource "aws_sns_topic_subscription" "lp_bad_2" {
  topic_arn = aws_sns_topic.fanout.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.fn["b"].arn
}

resource "aws_s3_bucket" "images" {
  bucket = "images"
}

resource "aws_s3_bucket_notification" "lp_bad_3" {
  bucket = aws_s3_bucket.images.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.fn["c"].arn
    events              = ["s3:ObjectCreated:*"]
  }
}

resource "aws_lambda_permission" "fn_d_from_sns" {
  statement_id  = "sns"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["d"].function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.fanout.arn
}

resource "aws_cloudwatch_event_target" "lp_bad_4" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_lambda_function.fn["d"].arn
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/app"
  retention_in_days = 14
}

resource "aws_cloudwatch_log_subscription_filter" "lp_bad_5" {
  name            = "errors"
  log_group_name  = aws_cloudwatch_log_group.app.name
  filter_pattern  = "ERROR"
  destination_arn = aws_lambda_function.fn["e"].arn
}

resource "aws_lambda_permission" "fn_f_from_events" {
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["f"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.orders.arn
}

resource "aws_cloudwatch_event_target" "lp_ok_1" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_lambda_function.fn["f"].arn
}

resource "aws_lambda_function" "workers" {
  for_each      = toset(["resize", "thumbnail"])
  function_name = "worker-${each.key}"
  role          = "arn:aws:iam::123456789012:role/worker"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "worker.zip"
}

resource "aws_lambda_permission" "workers_from_sns" {
  for_each      = aws_lambda_function.workers
  statement_id  = "sns-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = each.value.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.fanout.arn
}

resource "aws_sns_topic_subscription" "lp_ok_2" {
  topic_arn = aws_sns_topic.fanout.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.workers["resize"].arn
}

resource "aws_lambda_permission" "fn_h_any" {
  statement_id  = "configured"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["h"].function_name
  principal     = var.principal
}

resource "aws_cloudwatch_event_target" "lp_ok_3" {
  rule = aws_cloudwatch_event_rule.orders.name
  arn  = aws_lambda_function.fn["h"].arn
}

# --- cloudfront_spa_error_page_masks_api ---------------------------------------------

resource "aws_cloudfront_distribution" "spa_bad_1" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  origin {
    domain_name = "api.example.com"
    origin_id   = "api"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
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
    target_origin_id       = "api"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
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

resource "aws_cloudfront_distribution" "spa_bad_2" {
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
      origin_protocol_policy = "https-only"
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
    path_pattern           = "/v1/*"
    target_origin_id       = "backend"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 403
    response_code      = 200
    response_page_path = "/index.html"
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

resource "aws_cloudfront_distribution" "spa_bad_3" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "api/*"
    target_origin_id       = "site"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 403
    response_code      = 200
    response_page_path = "/index.html"
  }
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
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

resource "aws_cloudfront_distribution" "spa_bad_4" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  origin {
    domain_name = "alb.example.com"
    origin_id   = "alb"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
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
    path_pattern           = "/graphql"
    target_origin_id       = "alb"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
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

resource "aws_cloudfront_distribution" "spa_bad_5" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/backend-api/*"
    target_origin_id       = "site"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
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

resource "aws_cloudfront_distribution" "spa_ok_1" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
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

resource "aws_cloudfront_distribution" "spa_ok_2" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    target_origin_id       = "site"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 404
    response_code      = 404
    response_page_path = "/404.html"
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

resource "aws_cloudfront_distribution" "spa_ok_3" {
  enabled = true
  origin {
    domain_name = "site.s3.amazonaws.com"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  ordered_cache_behavior {
    path_pattern           = "/images/*"
    target_origin_id       = "site"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  custom_error_response {
    error_code         = 404
    response_code      = 200
    response_page_path = "/index.html"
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

# --- security_group_inline_and_standalone_rules ----------------------------------------

resource "aws_security_group" "sg_bad_1" {
  name   = "sg-bad-1"
  vpc_id = "vpc-123"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_security_group_rule" "sg_bad_1_extra" {
  type              = "ingress"
  security_group_id = aws_security_group.sg_bad_1.id
  from_port         = 8080
  to_port           = 8080
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_security_group" "sg_bad_2" {
  name   = "sg-bad-2"
  vpc_id = "vpc-123"
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_security_group_rule" "sg_bad_2_extra" {
  type              = "egress"
  security_group_id = aws_security_group.sg_bad_2.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.1.0.0/16"]
}

resource "aws_security_group" "sg_bad_3" {
  name   = "sg-bad-3"
  vpc_id = "vpc-123"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "sg_bad_3_extra" {
  security_group_id = aws_security_group.sg_bad_3.id
  cidr_ipv4         = "10.2.0.0/16"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}

resource "aws_security_group" "sg_bad_4" {
  name   = "sg-bad-4"
  vpc_id = "vpc-123"
  dynamic "ingress" {
    for_each = [443, 8443]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["10.0.0.0/8"]
    }
  }
}

resource "aws_security_group_rule" "sg_bad_4_extra" {
  type              = "ingress"
  security_group_id = aws_security_group.sg_bad_4.id
  from_port         = 9090
  to_port           = 9090
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_security_group" "sg_bad_5" {
  name   = "sg-bad-5"
  vpc_id = "vpc-123"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_vpc_security_group_egress_rule" "sg_bad_5_extra" {
  security_group_id = aws_security_group.sg_bad_5.id
  cidr_ipv4         = "10.3.0.0/16"
  ip_protocol       = "-1"
}

resource "aws_security_group" "sg_ok_1" {
  name   = "sg-ok-1"
  vpc_id = "vpc-123"
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "sg_ok_1_ingress" {
  type              = "ingress"
  security_group_id = aws_security_group.sg_ok_1.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_security_group" "sg_ok_2" {
  name   = "sg-ok-2"
  vpc_id = "vpc-123"
}

resource "aws_vpc_security_group_ingress_rule" "sg_ok_2_ingress" {
  security_group_id = aws_security_group.sg_ok_2.id
  cidr_ipv4         = "10.0.0.0/8"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_security_group" "sg_ok_3" {
  name   = "sg-ok-3"
  vpc_id = "vpc-123"
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.sg_ok_2.id]
  }
}

resource "aws_security_group_rule" "sg_ok_3_other" {
  type                     = "ingress"
  security_group_id        = aws_security_group.sg_ok_2.id
  from_port                = 6379
  to_port                  = 6379
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.sg_ok_3.id
}
