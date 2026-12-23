resource "aws_security_group" "size_33" {
  name = "app"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/33"]
  }
}

resource "aws_security_group" "no_size" {
  name = "app"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16", "10.2.0.7"]
  }
}

resource "aws_security_group" "valid" {
  name = "app"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16", "10.2.0.7/32"]
    ipv6_cidr_blocks = ["fd00:1::/64", "::1/128"]
  }
}

resource "aws_security_group_rule" "ports_reversed" {
  type              = "ingress"
  security_group_id = aws_security_group.valid.id
  protocol          = "tcp"
  from_port         = 8443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/16"]
}

resource "aws_security_group_rule" "ping" {
  type              = "ingress"
  security_group_id = aws_security_group.valid.id
  protocol          = "icmp"
  from_port         = 8
  to_port           = 0
  cidr_blocks       = ["10.0.0.0/16"]
}

resource "aws_security_group_rule" "from_variable" {
  type              = "ingress"
  security_group_id = aws_security_group.valid.id
  protocol          = "tcp"
  from_port         = var.first_port
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/16"]
}

resource "aws_vpc_security_group_ingress_rule" "port_too_high" {
  security_group_id = aws_security_group.valid.id
  ip_protocol       = "tcp"
  from_port         = 8000
  to_port           = 80000
  cidr_ipv4         = "10.0.0.0/16"
}

variable "first_port" {
  type = number
}

variable "runtime" {
  type = string
}

resource "aws_lambda_function" "refused" {
  function_name = "app"
  role          = "arn:aws:iam::493827165034:role/app"
  filename      = "app.zip"
  handler       = "app.handler"
  runtime       = "python3.7"
}

resource "aws_lambda_function" "unpatched" {
  function_name = "app"
  role          = "arn:aws:iam::493827165034:role/app"
  filename      = "app.zip"
  handler       = "app.handler"
  runtime       = "python3.9"
}

resource "aws_lambda_function" "supported" {
  function_name = "app"
  role          = "arn:aws:iam::493827165034:role/app"
  filename      = "app.zip"
  handler       = "app.handler"
  runtime       = "python3.13"
}

resource "aws_lambda_function" "chosen_elsewhere" {
  function_name = "app"
  role          = "arn:aws:iam::493827165034:role/app"
  filename      = "app.zip"
  handler       = "app.handler"
  runtime       = var.runtime
}
