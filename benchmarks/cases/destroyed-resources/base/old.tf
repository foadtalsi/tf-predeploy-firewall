resource "aws_dynamodb_table" "in_deleted_file" {
  name         = "in_deleted_file"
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

