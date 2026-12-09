variable "app_name" {
  type        = string
  description = "Application name prefix for Google Cloud resources"
}

variable "project_id" {
  type        = string
  description = "Google Cloud Project ID"
}

variable "region" {
  type        = string
  default     = "asia-northeast1"
  description = "Google Cloud region"
}

variable "container_image" {
  type        = string
  description = "Artifact Registry image URI"
}

variable "cdc_mode" {
  type        = string
  default     = "pg_notify"
  description = "CDC mode: pg_notify or pg_logical"
}

variable "enable_iam_auth" {
  type        = bool
  default     = true
  description = "Enable passwordless Cloud SQL IAM DB Authentication (Workload Identity)"
}
