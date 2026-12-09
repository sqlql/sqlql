output "hyperdrive_config_id" {
  value       = cloudflare_hyperdrive_config.sqlql_read.id
  description = "Cloudflare Hyperdrive ID for stateless CTE Queries"
}

output "external_db_provider" {
  value = var.external_db_provider
}
