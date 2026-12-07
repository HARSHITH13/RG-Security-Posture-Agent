package main

import rego.v1

# OPA/Conftest policies for terraform_prj (run against `terraform show -json` plan output).

resources contains r if {
	some r in input.resource_changes
	r.change.actions[_] != "delete"
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	r.change.after.min_tls_version != "TLS1_2"
	msg := sprintf("%s: storage accounts must enforce TLS1_2", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	r.change.after.https_traffic_only_enabled == false
	msg := sprintf("%s: storage accounts must be HTTPS only", [r.address])
}

deny contains msg if {
	some r in resources
	startswith(r.type, "azurerm_linux_web_app")
	r.change.after.https_only != true
	msg := sprintf("%s: web apps must be HTTPS only", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_key_vault"
	r.change.after.purge_protection_enabled != true
	msg := sprintf("%s: Key Vault purge protection must be enabled", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_key_vault"
	r.change.after.rbac_authorization_enabled != true
	msg := sprintf("%s: Key Vault must use RBAC authorization", [r.address])
}

deny contains msg if {
	some r in resources
	r.type in {"azurerm_postgresql_flexible_server", "azurerm_redis_cache"}
	r.change.after.public_network_access_enabled == true
	msg := sprintf("%s: data stores must not allow public network access", [r.address])
}
