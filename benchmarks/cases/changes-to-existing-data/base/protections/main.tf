resource "aws_dynamodb_table" "guard_removed" {
  name         = "guard_removed"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  lifecycle {
    prevent_destroy = true
  }
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "guard_false" {
  name         = "guard_false"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  lifecycle {
    prevent_destroy = true
  }
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "guard_kept" {
  name         = "guard_kept"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  lifecycle {
    prevent_destroy = true
  }
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "protection_false" {
  name         = "protection_false"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  deletion_protection_enabled = true
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "protection_dropped" {
  name         = "protection_dropped"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  deletion_protection_enabled = true
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "protection_by_variable" {
  name         = "protection_by_variable"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  deletion_protection_enabled = var.protected
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "protection_kept" {
  name         = "protection_kept"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  deletion_protection_enabled = true
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "never_protected" {
  name         = "never_protected"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

variable "protected" {
  default = true
}
