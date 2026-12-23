# --- traffic in clear ---

resource "azurerm_mysql_server" "clear" {
  name                          = "orders"
  location                      = "westeurope"
  resource_group_name           = "orders"
  sku_name                      = "GP_Gen5_2"
  version                       = "8.0"
  ssl_enforcement_enabled       = false
  public_network_access_enabled = true
}

resource "azurerm_mysql_server" "encrypted" {
  name                             = "orders"
  location                         = "westeurope"
  resource_group_name              = "orders"
  sku_name                         = "GP_Gen5_2"
  version                          = "8.0"
  ssl_enforcement_enabled          = true
  ssl_minimal_tls_version_enforced = "TLS1_2"
  public_network_access_enabled    = false
}

resource "aws_ecs_task_definition" "clear_volume" {
  family                = "worker"
  container_definitions = "[]"
  volume {
    name = "shared"
    efs_volume_configuration {
      file_system_id = "fs-0a1b2c3d"
    }
  }
}

resource "aws_ecs_task_definition" "no_shared_volume" {
  family                = "worker"
  container_definitions = "[]"
  volume {
    name = "scratch"
  }
}

resource "azurerm_linux_web_app" "plain_http" {
  name                = "shop"
  location            = "westeurope"
  resource_group_name = "shop"
  service_plan_id     = "plan"
  site_config {}
}

resource "azurerm_linux_web_app" "https" {
  name                = "shop"
  location            = "westeurope"
  resource_group_name = "shop"
  service_plan_id     = "plan"
  https_only          = true
  site_config {}
}

resource "azurerm_linux_web_app" "chosen_elsewhere" {
  name                = "shop"
  location            = "westeurope"
  resource_group_name = "shop"
  service_plan_id     = "plan"
  https_only          = var.https_only
  site_config {}
}

variable "https_only" {
  type = bool
}

# --- data stored in clear ---

resource "aws_sqs_queue" "clear" {
  name                    = "orders"
  sqs_managed_sse_enabled = false
}

resource "aws_sqs_queue" "default" {
  name = "orders-default"
}

resource "aws_sqs_queue" "own_key" {
  name                    = "orders-key"
  sqs_managed_sse_enabled = false
  kms_master_key_id       = "alias/orders"
}

# --- who gets in ---

resource "azurerm_container_registry" "shared_password" {
  name                = "images"
  location            = "westeurope"
  resource_group_name = "images"
  sku                 = "Premium"
  admin_enabled       = true
}

resource "azurerm_container_registry" "identities" {
  name                = "images"
  location            = "westeurope"
  resource_group_name = "images"
  sku                 = "Premium"
}

resource "google_compute_instance" "serial_console" {
  name         = "worker"
  machine_type = "e2-small"
  metadata = {
    serial-port-enable = "TRUE"
  }
}

resource "google_compute_instance" "closed" {
  name         = "worker"
  machine_type = "e2-small"
  metadata = {
    serial-port-enable = "FALSE"
    enable-oslogin     = "TRUE"
  }
}

# --- what is left after a mistake ---

resource "google_sql_database_instance" "no_backup" {
  name             = "orders"
  database_version = "POSTGRES_16"
  settings {
    tier = "db-custom-2-7680"
  }
}

resource "google_sql_database_instance" "backed_up" {
  name             = "orders"
  database_version = "POSTGRES_16"
  settings {
    tier = "db-custom-2-7680"
    backup_configuration {
      enabled = true
    }
  }
}

resource "google_sql_database_instance" "replica" {
  name                 = "orders-replica"
  database_version     = "POSTGRES_16"
  master_instance_name = "orders"
  settings {
    tier = "db-custom-2-7680"
  }
}

resource "aws_guardduty_detector" "suspended" {
  enable = false
}

resource "aws_guardduty_detector" "watching" {
  enable = true
}

resource "aws_s3_bucket_public_access_block" "half" {
  bucket              = "reports"
  block_public_acls   = true
  block_public_policy = true
}

resource "aws_s3_bucket_public_access_block" "whole" {
  bucket                  = "reports"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- the load balancer's older name ---

resource "aws_alb" "internal" {
  name     = "internal"
  internal = true
}
