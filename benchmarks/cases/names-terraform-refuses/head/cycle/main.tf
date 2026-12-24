resource "aws_security_group" "web" {
  name        = "web"
  description = aws_security_group.app.id
}

resource "aws_security_group" "app" {
  name        = "app"
  description = aws_security_group.web.id
}

locals {
  first  = local.second
  second = local.third
  third  = local.first
  fourth = local.fifth
  fifth  = "end"
}

resource "aws_sqs_queue" "self_named" {
  name = "self-named"
  tags = {
    Next = aws_sqs_queue.self_named_dlq.arn
  }
}

resource "aws_sqs_queue" "self_named_dlq" {
  name = "self-named-dlq"
}

