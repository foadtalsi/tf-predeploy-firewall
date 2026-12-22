resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "inside" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_subnet" "outside" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "192.168.1.0/24"
}

resource "aws_subnet" "same_range" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_dynamodb_table" "undeclared_key" {
  name         = "undeclared-key"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "identifier"
    type = "S"
  }
}

resource "aws_dynamodb_table" "unused_attribute" {
  name         = "unused-attribute"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  attribute {
    name = "status"
    type = "S"
  }
}

resource "aws_dynamodb_table" "indexed" {
  name         = "indexed"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  attribute {
    name = "status"
    type = "S"
  }
  global_secondary_index {
    name            = "by-status"
    hash_key        = "status"
    projection_type = "ALL"
  }
}

resource "aws_lambda_function" "too_long" {
  function_name = "too-long"
  role          = "arn:aws:iam::493827165034:role/worker"
  timeout       = 5000
}

resource "aws_lambda_function" "longest" {
  function_name = "longest"
  role          = "arn:aws:iam::493827165034:role/worker"
  timeout       = 900
}
