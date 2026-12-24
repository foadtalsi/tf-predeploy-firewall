resource "azurerm_subnet" "open" {
  name                 = "applications"
  resource_group_name  = "platform"
  virtual_network_name = "main"
  address_prefixes     = ["10.0.1.0/24"]
}

resource "azurerm_subnet" "filtered" {
  name                 = "databases"
  resource_group_name  = "platform"
  virtual_network_name = "main"
  address_prefixes     = ["10.0.2.0/24"]
}

resource "azurerm_subnet" "gateway" {
  name                 = "GatewaySubnet"
  resource_group_name  = "platform"
  virtual_network_name = "main"
  address_prefixes     = ["10.0.3.0/24"]
}

resource "azurerm_subnet_network_security_group_association" "filtered" {
  subnet_id                 = azurerm_subnet.filtered.id
  network_security_group_id = "/subscriptions/x/networkSecurityGroups/databases"
}

resource "azurerm_mssql_server" "silent" {
  name                = "silent"
  resource_group_name = "platform"
  location            = "westeurope"
  version             = "12.0"
}

resource "azurerm_mssql_server" "audited" {
  name                = "audited"
  resource_group_name = "platform"
  location            = "westeurope"
  version             = "12.0"
}

resource "azurerm_mssql_server_extended_auditing_policy" "audited" {
  server_id              = azurerm_mssql_server.audited.id
  log_monitoring_enabled = true
}
