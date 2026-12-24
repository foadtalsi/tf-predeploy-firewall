resource "azurerm_kubernetes_cluster" "observed" {
  name                = "observed"
  location            = "westeurope"
  resource_group_name = "platform"
  dns_prefix          = "observed"
}

resource "azurerm_databricks_workspace" "silent" {
  name                = "silent"
  location            = "westeurope"
  resource_group_name = "platform"
  sku                 = "premium"
}

resource "azurerm_monitor_diagnostic_setting" "without_audit" {
  name                       = "scheduler"
  target_resource_id         = azurerm_kubernetes_cluster.observed.id
  log_analytics_workspace_id = "/subscriptions/x/workspaces/main"
  enabled_log {
    category = "kube-scheduler"
  }
}

resource "azurerm_monitor_diagnostic_setting" "with_audit" {
  name                       = "audit"
  target_resource_id         = azurerm_kubernetes_cluster.observed.id
  log_analytics_workspace_id = "/subscriptions/x/workspaces/main"
  enabled_log {
    category = "kube-audit-admin"
  }
}
