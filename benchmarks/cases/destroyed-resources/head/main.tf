resource "aws_dynamodb_table" "renamed_new" {
  name         = "renamed"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_dynamodb_table" "moved_new" {
  name         = "moved"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_dynamodb_table" "kept" {
  name         = "kept"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_dynamodb_table" "readdressed" {
  for_each     = toset(["eu"])
  name         = "readdressed"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  lifecycle {
    prevent_destroy = true
  }
}

moved {
  from = aws_dynamodb_table.moved
  to   = aws_dynamodb_table.moved_new
}

removed {
  from = aws_dynamodb_table.forgotten
  lifecycle {
    destroy = false
  }
}

variable "engine" {
  default = "postgres"
}

variable "size" {
  default = "db.t4g.small"
}

resource "aws_db_instance" "engine_by_variable" {
  engine         = var.engine
  instance_class = "db.t4g.micro"
}

resource "aws_db_instance" "class_by_variable" {
  engine         = "postgres"
  instance_class = var.size
}
