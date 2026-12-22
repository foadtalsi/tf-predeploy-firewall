# unknown_count_expression

variable "create" {
  default = true
}

variable "subnets" {
  default = []
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_dx_gateway" "this" {
  name            = "dx"
  amazon_side_asn = "64512"
}

resource "aws_kms_key" "logs" {}

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = "{}"
}

locals {
  dx_gateway_id = aws_dx_gateway.this.id
  key_arn       = aws_kms_key.logs.arn
  enabled       = var.create
}

resource "aws_internet_gateway" "count_bad_1" {
  count  = aws_vpc.main.id == "" ? 0 : 1
  vpc_id = aws_vpc.main.id
}

resource "aws_dx_gateway_association" "count_bad_2" {
  count                 = local.dx_gateway_id == null ? 0 : 1
  dx_gateway_id         = local.dx_gateway_id
  associated_gateway_id = "vgw-123"
}

resource "aws_cloudwatch_log_group" "count_bad_3" {
  count      = local.key_arn != null ? 1 : 0
  name       = "/app"
  kms_key_id = local.key_arn
}

resource "aws_iam_role_policy_attachment" "count_bad_4" {
  count      = aws_iam_role.app.arn != "" ? 1 : 0
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_flow_log" "count_bad_5" {
  count           = length(aws_vpc.main.id) > 0 ? 1 : 0
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL"
  log_destination = "arn:aws:s3:::flow-logs"
}

resource "aws_internet_gateway" "count_ok_1" {
  count  = var.create ? 1 : 0
  vpc_id = aws_vpc.main.id
}

resource "aws_route_table" "count_ok_2" {
  count  = length(var.subnets)
  vpc_id = aws_vpc.main.id
}

resource "aws_eip" "count_ok_3" {
  count  = local.enabled ? 1 : 0
  domain = "vpc"
}

resource "aws_subnet" "length_conditional" {
  count      = var.create ? 0 : 2
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.9.0/24"
}

# The number of instances is known while planning, even when it depends on a condition.
resource "aws_eip" "count_ok_5" {
  count  = length(aws_subnet.length_conditional) > 0 ? 1 : 0
  domain = "vpc"
}

resource "aws_subnet" "length_ok" {
  count      = 2
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.10.0/24"
}

resource "aws_eip" "count_ok_4" {
  count  = length(aws_subnet.length_ok) > 0 ? 1 : 0
  domain = "vpc"
}
