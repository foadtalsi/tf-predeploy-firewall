resource "azurerm_mssql_firewall_rule" "all_of_azure" {
  name             = "azure"
  server_id        = var.server_id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}

resource "azurerm_mssql_firewall_rule" "office" {
  name             = "office"
  server_id        = var.server_id
  start_ip_address = "198.51.100.7"
  end_ip_address   = "198.51.100.7"
}

resource "azurerm_container_app" "http" {
  name                         = "http"
  container_app_environment_id = var.environment_id
  resource_group_name          = "shop"
  revision_mode                = "Single"
  ingress {
    allow_insecure_connections = true
    target_port                = 8080
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }
  template {
    container {
      name   = "shop"
      image  = "acmeshop.azurecr.io/shop:1.4.2"
      cpu    = 0.25
      memory = "0.5Gi"
    }
  }
}

variable "server_id" {
  type = string
}

variable "environment_id" {
  type = string
}
