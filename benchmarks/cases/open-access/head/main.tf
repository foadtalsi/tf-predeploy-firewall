variable "db_password" {
  type      = string
  sensitive = true
}

variable "source_database" {
  type    = string
  default = null
}

# --- GitHub Actions trust ---

data "aws_iam_policy_document" "github_any_repository" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:*"]
    }
  }
}

data "aws_iam_policy_document" "github_one_owner" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:acme/*"]
    }
  }
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "github_audience_only" {
  name = "github-audience-only"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = { StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }
    }]
  })
}

resource "aws_iam_role" "github_by_owner_claim" {
  name = "github-by-owner-claim"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringLike   = { "token.actions.githubusercontent.com:sub" = "repo:*" }
        StringEquals = { "token.actions.githubusercontent.com:repository_owner" = "acme" }
      }
    }]
  })
}

# --- Lambda ---

resource "aws_lambda_permission" "anyone" {
  action        = "lambda:InvokeFunction"
  function_name = "worker"
  principal     = "*"
}

resource "aws_lambda_permission" "organization" {
  action           = "lambda:InvokeFunction"
  function_name    = "worker"
  principal        = "*"
  principal_org_id = "o-abc1234567"
}

resource "aws_lambda_permission" "api_gateway" {
  action        = "lambda:InvokeFunction"
  function_name = "worker"
  principal     = "apigateway.amazonaws.com"
}

# --- images and snapshots ---

resource "aws_ami_launch_permission" "everyone" {
  image_id = "ami-0a1b2c3d4e5f60718"
  group    = "all"
}

resource "aws_ami_launch_permission" "one_account" {
  image_id   = "ami-0a1b2c3d4e5f60718"
  account_id = "493827165034"
}

resource "aws_db_snapshot" "everyone" {
  db_instance_identifier = "orders"
  db_snapshot_identifier = "orders-public"
  shared_accounts        = ["all"]
}

resource "aws_db_snapshot" "one_account" {
  db_instance_identifier = "orders"
  db_snapshot_identifier = "orders-shared"
  shared_accounts        = ["493827165034"]
}

# --- containers ---

resource "aws_ecs_task_definition" "privileged" {
  family = "privileged"
  container_definitions = jsonencode([{
    name       = "app"
    image      = "app:1.4.2"
    privileged = true
  }])
}

resource "aws_ecs_task_definition" "unprivileged" {
  family = "unprivileged"
  container_definitions = jsonencode([{
    name       = "app"
    image      = "app:1.4.2"
    privileged = false
  }])
}

# --- Azure ---

resource "azurerm_mssql_firewall_rule" "everyone" {
  name             = "everyone"
  server_id        = "server"
  start_ip_address = "0.0.0.0"
  end_ip_address   = "255.255.255.255"
}

resource "azurerm_postgresql_flexible_server_firewall_rule" "nearly_everyone" {
  name             = "nearly-everyone"
  server_id        = "server"
  start_ip_address = "0.0.0.1"
  end_ip_address   = "255.255.255.254"
}

resource "azurerm_mssql_firewall_rule" "azure_services" {
  name             = "azure-services"
  server_id        = "server"
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}

resource "azurerm_mssql_firewall_rule" "office" {
  name             = "office"
  server_id        = "server"
  start_ip_address = "198.51.100.0"
  end_ip_address   = "198.51.100.255"
}

data "azurerm_subscription" "current" {}

resource "azurerm_resource_group" "app" {
  name     = "app"
  location = "westeurope"
}

resource "azurerm_role_assignment" "subscription_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = "7d1f6f0e-6a55-4a5c-9f0e-3f1f5d0c2b11"
}

resource "azurerm_role_assignment" "group_owner" {
  scope                = azurerm_resource_group.app.id
  role_definition_name = "Owner"
  principal_id         = "7d1f6f0e-6a55-4a5c-9f0e-3f1f5d0c2b11"
}

resource "azurerm_role_assignment" "subscription_reader" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Reader"
  principal_id         = "7d1f6f0e-6a55-4a5c-9f0e-3f1f5d0c2b11"
}

# --- secrets ---

locals {
  database_host = "db.internal.acme.io"
  database      = "postgres://app:Winter-Harbor-2291@${local.database_host}/orders"
  public_site   = "https://www.acme.io/orders"
}

resource "aws_ssm_parameter" "plain_password" {
  name  = "/prod/db/password"
  type  = "String"
  value = var.db_password
}

resource "aws_ssm_parameter" "written_password" {
  name  = "/prod/db/adminPassword"
  type  = "SecureString"
  value = "Winter-Harbor-2291"
}

resource "aws_ssm_parameter" "set_by_hand" {
  name  = "/prod/db/password"
  type  = "SecureString"
  value = "managed-outside-terraform"
  lifecycle {
    ignore_changes = [value]
  }
}

resource "aws_ssm_parameter" "encrypted_password" {
  name  = "/prod/db/password"
  type  = "SecureString"
  value = var.db_password
}

resource "aws_ssm_parameter" "secret_address" {
  name  = "/prod/db/secret"
  type  = "String"
  value = aws_secretsmanager_secret.db.arn
}

resource "aws_ssm_parameter" "host" {
  name  = "/prod/db/host"
  type  = "String"
  value = "db.internal.acme.io"
}

resource "aws_secretsmanager_secret" "db" {
  name = "db"
}

resource "aws_lambda_function" "written_environment" {
  function_name = "written-environment"
  role          = "arn:aws:iam::493827165034:role/worker"
  environment {
    variables = {
      PG_PASS     = "Winter-Harbor-2291"
      JWT_SIGNING = "harbor-lantern-7714"
    }
  }
}

resource "aws_lambda_function" "referenced_environment" {
  function_name = "referenced-environment"
  role          = "arn:aws:iam::493827165034:role/worker"
  environment {
    variables = {
      PG_PASS        = var.db_password
      ENCRYPTION_KEY = "arn:aws:kms:eu-west-1:493827165034:key/7d1f6f0e-6a55-4a5c-9f0e-3f1f5d0c2b11"
      HEALTH_PASS    = "true"
    }
  }
}

# --- a key policy and read replicas ---

data "aws_iam_policy_document" "key" {
  statement {
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::493827165034:root"]
    }
  }
}

resource "aws_db_instance" "replica" {
  identifier              = "orders-replica"
  instance_class          = "db.t4g.medium"
  replicate_source_db     = "orders"
  skip_final_snapshot     = true
  backup_retention_period = 0
}

resource "aws_db_instance" "maybe_replica" {
  identifier              = "orders-maybe"
  instance_class          = "db.t4g.medium"
  replicate_source_db     = var.source_database
  skip_final_snapshot     = true
  backup_retention_period = 0
}
