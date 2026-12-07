resource "azurerm_storage_account" "reports" {
  name                            = "strgplusreports"
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_0"
  https_traffic_only_enabled      = false
}

resource "azurerm_postgresql_flexible_server" "payments" {
  name                          = "psql-rgplus-payments"
  resource_group_name           = var.resource_group_name
  location                      = var.location
  version                       = "15"
  public_network_access_enabled = true
  sku_name                      = "GP_Standard_D2s_v3"
}

resource "azurerm_linux_web_app" "payments_api" {
  name                = "app-rgplus-payments"
  resource_group_name = var.resource_group_name
  location            = var.location
  service_plan_id     = var.service_plan_id
  https_only          = true

  site_config {
    ftps_state = "AllAllowed"
  }
}
