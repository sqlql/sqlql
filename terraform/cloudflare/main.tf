terraform {
  required_version = ">= 1.6.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
  }
}

resource "cloudflare_hyperdrive_config" "sqlql_read" {
  account_id = var.account_id
  name       = "${var.app_name}-hyperdrive-read"

  origin = {
    database = var.external_pg_database
    host     = var.external_pg_host
    password = var.external_pg_password
    port     = 5432
    scheme   = "postgres"
    user     = var.external_pg_user
  }
}
