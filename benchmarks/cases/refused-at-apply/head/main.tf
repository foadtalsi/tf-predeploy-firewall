# In each pair, the first is refused and the second is valid.
resource "aws_ecs_task_definition" "number_in_the_environment" {
  family = "orders"

  container_definitions = jsonencode([{
    name        = "orders"
    image       = "orders:1.4.2"
    memory      = 256
    environment = [{ name = "RETRIES", value = 3 }]
  }])
}

resource "aws_ecs_task_definition" "valid" {
  family = "orders"

  container_definitions = jsonencode([{
    name        = "orders"
    image       = "orders:1.4.2"
    memory      = 256
    environment = [{ name = "RETRIES", value = "3" }]
  }])
}

resource "aws_dynamodb_table" "stream_without_view" {
  name           = "orders"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "id"
  stream_enabled = true

  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "valid" {
  name           = "orders"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "id"
  stream_enabled = true
  stream_view_type = "NEW_IMAGE"

  attribute {
    name = "id"
    type = "S"
  }
}

resource "google_sql_database_instance" "size_of_another_edition" {
  name             = "orders"
  database_version = "POSTGRES_17"
  region           = "europe-west1"

  settings {
    tier = "db-custom-2-7680"
  }
}

resource "google_sql_database_instance" "valid" {
  name             = "orders"
  database_version = "POSTGRES_17"
  region           = "europe-west1"

  settings {
    tier    = "db-custom-2-7680"
    edition = "ENTERPRISE"
  }
}
