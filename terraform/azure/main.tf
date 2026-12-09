terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

resource "azurerm_postgresql_flexible_server" "sqlql" {
  name                = "${var.app_name}-pg"
  resource_group_name = var.resource_group_name
  location            = var.location
  version             = "16"
  sku_name            = "GP_Standard_D2s_v3"

  authentication {
    active_directory_auth_enabled = var.enable_entra_auth
    password_auth_enabled         = !var.enable_entra_auth
  }
}

resource "azurerm_postgresql_flexible_server_configuration" "wal_level" {
  name      = "wal_level"
  server_id = azurerm_postgresql_flexible_server.sqlql.id
  value     = var.cdc_mode == "pg_logical" ? "LOGICAL" : "REPLICA"
}
