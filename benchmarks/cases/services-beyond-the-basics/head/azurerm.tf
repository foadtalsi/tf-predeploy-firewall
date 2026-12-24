resource "azurerm_cdn_endpoint_custom_domain" "open" {
  name            = "open"
  cdn_endpoint_id = var.cdn_endpoint_id
  host_name       = "www.orders-shop.com"
  cdn_managed_https {
    certificate_type = "Dedicated"
    protocol_type    = "ServerNameIndication"
    tls_version      = "TLS10"
  }
}

resource "azurerm_cdn_endpoint_custom_domain" "safe" {
  name            = "safe"
  cdn_endpoint_id = var.cdn_endpoint_id
  host_name       = "www.orders-shop.net"
  cdn_managed_https {
    certificate_type = "Dedicated"
    protocol_type    = "ServerNameIndication"
    tls_version      = "TLS12"
  }
}

resource "azurerm_synapse_sql_pool" "open" {
  name                 = "open"
  synapse_workspace_id = var.workspace_id
  sku_name             = "DW100c"
  data_encrypted       = false
}

resource "azurerm_synapse_sql_pool" "safe" {
  name                 = "safe"
  synapse_workspace_id = var.workspace_id
  sku_name             = "DW100c"
  data_encrypted       = true
}

resource "azurerm_active_directory_domain_service" "open" {
  name = "open"
  security {
    ntlm_v1_enabled = true
  }
}

resource "azurerm_active_directory_domain_service" "safe" {
  name = "safe"
  security {
    ntlm_v1_enabled = false
  }
}

resource "azurerm_application_gateway" "open" {
  name = "open"
  http_listener {
    name                           = "site"
    frontend_ip_configuration_name = "front"
    frontend_port_name             = "port"
    protocol                       = "Http"
  }
}

resource "azurerm_application_gateway" "safe" {
  name = "safe"
  http_listener {
    name                           = "site"
    frontend_ip_configuration_name = "front"
    frontend_port_name             = "port"
    protocol                       = "Https"
    ssl_certificate_name           = "site"
  }
}

resource "azurerm_storage_account" "open" {
  name                     = "ordersopen"
  account_tier             = "Standard"
  account_replication_type = "LRS"
}

resource "azurerm_storage_account" "safe" {
  name                     = "orderssafe"
  account_tier             = "Standard"
  account_replication_type = "ZRS"
  local_user_enabled       = false
  blob_properties {
    versioning_enabled = true
  }
}

resource "azurerm_key_vault" "open" {
  name      = "orders-open"
  sku_name  = "standard"
  tenant_id = var.tenant_id
}

resource "azurerm_key_vault" "safe" {
  name                       = "orders-safe"
  sku_name                   = "standard"
  tenant_id                  = var.tenant_id
  rbac_authorization_enabled = true
}

resource "azurerm_container_registry" "open" {
  name = "ordersopen"
  sku  = "Premium"
}

resource "azurerm_container_registry" "safe" {
  name = "orderssafe"
  sku  = "Basic"
}

resource "azurerm_linux_web_app" "open" {
  name = "orders-open"
  site_config {
    always_on = false
    cors {
      allowed_origins = ["*"]
    }
  }
}

resource "azurerm_linux_web_app" "safe" {
  name = "orders-safe"
  site_config {
    cors {
      allowed_origins = ["https://www.orders-shop.com"]
    }
  }
}

resource "azurerm_api_management_api" "open" {
  name                  = "open"
  protocols             = ["http", "https"]
  subscription_required = false
}

resource "azurerm_api_management_api" "safe" {
  name      = "safe"
  protocols = ["https"]
}

resource "azurerm_service_fabric_cluster" "open" {
  name = "open"
}

resource "azurerm_service_fabric_cluster" "safe" {
  name = "safe"
  azure_active_directory {
    tenant_id              = var.tenant_id
    cluster_application_id = var.cluster_application_id
    client_application_id  = var.client_application_id
  }
}

resource "azurerm_linux_virtual_machine" "open" {
  name = "open"
}

resource "azurerm_linux_virtual_machine" "safe" {
  name                = "safe"
  secure_boot_enabled = true
  vtpm_enabled        = true
}

resource "azurerm_kubernetes_cluster" "open" {
  name = "open"
  default_node_pool {
    name = "system"
  }
}

resource "azurerm_kubernetes_cluster" "safe" {
  name = "safe"
  default_node_pool {
    name                    = "system"
    host_encryption_enabled = true
  }
  microsoft_defender {
    log_analytics_workspace_id = var.workspace_id
  }
}

resource "azurerm_app_configuration" "open" {
  name = "orders-open"
  sku  = "standard"
}

resource "azurerm_app_configuration" "safe" {
  name                     = "orders-safe"
  sku                      = "standard"
  purge_protection_enabled = true
}

resource "azurerm_managed_disk" "open" {
  name = "open"
}

resource "azurerm_managed_disk" "safe" {
  name                          = "safe"
  public_network_access_enabled = false
  network_access_policy         = "DenyAll"
}

resource "azurerm_dev_test_linux_virtual_machine" "open" {
  name                       = "open"
  disallow_public_ip_address = false
}

resource "azurerm_dev_test_linux_virtual_machine" "safe" {
  name                       = "safe"
  disallow_public_ip_address = true
}

resource "azurerm_bastion_host" "open" {
  name                   = "open"
  sku                    = "Standard"
  shareable_link_enabled = true
}

resource "azurerm_bastion_host" "safe" {
  name = "safe"
  sku  = "Standard"
}
