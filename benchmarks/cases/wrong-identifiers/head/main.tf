# Refused by the cloud, and accepted by terraform validate.
resource "aws_route_table_association" "vpc_for_a_subnet" {
  subnet_id      = data.aws_vpc.main.id
  route_table_id = data.aws_route_table.private.id
}

resource "aws_lambda_event_source_mapping" "table_for_its_stream" {
  event_source_arn  = data.aws_dynamodb_table.orders.arn
  function_name     = "orders"
  starting_position = "LATEST"
}

resource "google_project_iam_member" "email_alone" {
  project = "acme-orders"
  role    = "roles/logging.logWriter"
  member  = data.google_service_account.orders.email
}

# Valid, and alike.
resource "aws_route_table_association" "valid" {
  subnet_id      = data.aws_subnet.private.id
  route_table_id = data.aws_route_table.private.id
}

resource "aws_lambda_event_source_mapping" "valid" {
  event_source_arn  = data.aws_dynamodb_table.orders.stream_arn
  function_name     = "orders"
  starting_position = "LATEST"
}

resource "google_project_iam_member" "valid" {
  project = "acme-orders"
  role    = "roles/logging.logWriter"
  member  = data.google_service_account.orders.member
}

data "aws_vpc" "main" {
  id = "vpc-0123456789abcdef0"
}

data "aws_subnet" "private" {
  id = "subnet-0123456789abcdef0"
}

data "aws_route_table" "private" {
  route_table_id = "rtb-0123456789abcdef0"
}

data "aws_dynamodb_table" "orders" {
  name = "orders"
}

data "google_service_account" "orders" {
  account_id = "orders"
}
