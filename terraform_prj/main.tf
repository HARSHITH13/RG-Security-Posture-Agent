# Phase 0 skeleton: resource group, observability and Key Vault. App Service, Functions, PostgreSQL, Redis,
# Storage and the Entra app registration modules are added in Phase 3/4 (04-implementation-plan.md).
# The LLM is the external SDC LLM Gateway; its API key is stored as a Key Vault secret.
locals {
  name = "rgsec-${var.env}"
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${local.name}"
  location = var.location
  tags     = var.tags
}

module "monitoring" {
  source              = "./modules/monitoring"
  name                = local.name
  location            = var.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = var.tags
}

module "keyvault" {
  source                     = "./modules/keyvault"
  name                       = local.name
  location                   = var.location
  resource_group_name        = azurerm_resource_group.main.name
  log_analytics_workspace_id = module.monitoring.log_analytics_workspace_id
  tags                       = var.tags
}
