variable "app_name" {
  type        = string
  description = "Application name prefix for AWS resources"
}

variable "region" {
  type        = string
  default     = "ap-northeast-1"
  description = "AWS region"
}

variable "container_image" {
  type        = string
  description = "Container image URI for sqlql web and migration jobs"
}

variable "cdc_mode" {
  type        = string
  default     = "pg_notify"
  description = "CDC mode: pg_notify or pg_logical"

  validation {
    condition     = contains(["pg_notify", "pg_logical"], var.cdc_mode)
    error_message = "cdc_mode must be pg_notify or pg_logical."
  }
}

variable "max_slot_wal_keep_size_mb" {
  type        = number
  default     = 2048
  description = "Maximum WAL retained by logical replication slots (MB)"
}

variable "enable_iam_auth" {
  type        = bool
  default     = true
  description = "Enable passwordless Outbound WIF via RDS IAM Database Authentication"
}

variable "sse_idle_timeout_seconds" {
  type        = number
  default     = 3600
  description = "ALB idle timeout for long-lived EMIT CHANGES SSE streams"
}
