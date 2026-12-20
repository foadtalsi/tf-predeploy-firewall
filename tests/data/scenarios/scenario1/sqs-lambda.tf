# ---------------------------------------------------------------------------
# Order events: API -> SQS -> Lambda -> SNS notifications
# ---------------------------------------------------------------------------

resource "aws_sqs_queue" "order_events_dlq" {
  name                      = "${local.name_prefix}-order-events-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true

  tags = {
    Name = "${local.name_prefix}-order-events-dlq"
  }
}

resource "aws_sqs_queue" "order_events" {
  name                       = "${local.name_prefix}-order-events"
  visibility_timeout_seconds = 180
  message_retention_seconds  = 1209600
  receive_wait_time_seconds  = 20
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.order_events_dlq.arn
    maxReceiveCount     = 5
  })

  tags = {
    Name = "${local.name_prefix}-order-events"
  }
}

resource "aws_sns_topic" "order_notifications" {
  name              = "${local.name_prefix}-order-notifications"
  kms_master_key_id = "alias/aws/sns"

  tags = {
    Name = "${local.name_prefix}-order-notifications"
  }
}

# ---------------------------------------------------------------------------
# Notifier Lambda
# ---------------------------------------------------------------------------

data "archive_file" "order_notifier" {
  type        = "zip"
  source_file = "${path.module}/lambda/order_notifier.py"
  output_path = "${path.module}/builds/order_notifier.zip"
}

resource "aws_cloudwatch_log_group" "notifier" {
  name              = "/aws/lambda/${local.name_prefix}-order-notifier"
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "notifier" {
  name               = "${local.name_prefix}-order-notifier"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json
}

resource "aws_iam_role_policy_attachment" "notifier_basic" {
  role       = aws_iam_role.notifier.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "notifier" {
  statement {
    sid       = "ConsumeOrderEvents"
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
    resources = [aws_sqs_queue.order_events.arn]
  }

  statement {
    sid       = "PublishNotifications"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.order_notifications.arn]
  }

  statement {
    sid       = "UseSnsEncryptionKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["sns.${var.aws_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "notifier" {
  name   = "order-notifier"
  role   = aws_iam_role.notifier.id
  policy = data.aws_iam_policy_document.notifier.json
}

resource "aws_lambda_function" "order_notifier" {
  function_name    = "${local.name_prefix}-order-notifier"
  description      = "Fans order events out to the notifications topic"
  role             = aws_iam_role.notifier.arn
  runtime          = "python3.12"
  handler          = "order_notifier.handler"
  filename         = data.archive_file.order_notifier.output_path
  source_code_hash = data.archive_file.order_notifier.output_base64sha256
  memory_size      = 256
  timeout          = 30

  environment {
    variables = {
      NOTIFICATIONS_TOPIC_ARN = aws_sns_topic.order_notifications.arn
      LOG_LEVEL               = "INFO"
    }
  }

  depends_on = [aws_cloudwatch_log_group.notifier]
}

resource "aws_lambda_event_source_mapping" "order_events" {
  event_source_arn                   = aws_sqs_queue.order_events.arn
  function_name                      = aws_lambda_function.order_notifier.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 5

  scaling_config {
    maximum_concurrency = 5
  }
}
