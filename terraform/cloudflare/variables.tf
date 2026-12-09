variable "app_name" {
  type = string
}

variable "account_id" {
  type = string
}

variable "external_db_provider" {
  type        = string
  default     = "neon"
  description = "External PostgreSQL provider: rds, cloudsql, azure, or neon"
}

variable "external_pg_host" {
  type = string
}

variable "external_pg_database" {
  type = string
}

variable "external_pg_user" {
  type    = string
  default = "sqlql_reader"
}

variable "external_pg_password" {
  type      = string
  sensitive = true
}

variable "cdc_mode" {
  type    = string
  default = "pg_logical"
}
