resource "azurerm_storage_account" "unlocked" {
  name                     = "acmeunlocked"
  resource_group_name      = "platform"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "ZRS"
}

resource "azurerm_storage_account" "locked" {
  name                     = "acmelocked"
  resource_group_name      = "platform"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "ZRS"
}

resource "azurerm_management_lock" "locked" {
  name       = "keep"
  scope      = azurerm_storage_account.locked.id
  lock_level = "CanNotDelete"
}

resource "azurerm_mssql_server" "unwatched" {
  name                          = "unwatched"
  resource_group_name           = "platform"
  location                      = "westeurope"
  version                       = "12.0"
  public_network_access_enabled = false
}

resource "azurerm_mssql_server" "watched" {
  name                          = "watched"
  resource_group_name           = "platform"
  location                      = "westeurope"
  version                       = "12.0"
  public_network_access_enabled = false
}

resource "azurerm_mssql_server_security_alert_policy" "watched" {
  resource_group_name          = "platform"
  server_name                  = azurerm_mssql_server.watched.name
  state                        = "Enabled"
  email_account_admins_enabled = true
}

resource "azurerm_search_service" "every_address" {
  name                         = "every-address"
  resource_group_name          = "platform"
  location                     = "westeurope"
  sku                          = "standard"
  local_authentication_enabled = true
  allowed_ips                  = ["0.0.0.0/0"]
}

resource "azurerm_search_service" "identities" {
  name                         = "identities"
  resource_group_name          = "platform"
  location                     = "westeurope"
  sku                          = "standard"
  local_authentication_enabled = false
  allowed_ips                  = ["203.0.113.0/24"]
}

resource "azurerm_api_management_backend" "clear" {
  name                = "clear"
  resource_group_name = "platform"
  api_management_name = "gateway"
  protocol            = "http"
  url                 = "http://orders.acme.io"
}

resource "azurerm_api_management_backend" "encrypted" {
  name                = "encrypted"
  resource_group_name = "platform"
  api_management_name = "gateway"
  protocol            = "http"
  url                 = "https://orders.acme.io"
}
