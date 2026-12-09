variable "app_name" {
  type = string
}

variable "resource_group_name" {
  type = string
}

variable "location" {
  type    = string
  default = "japaneast"
}

variable "container_image" {
  type = string
}

variable "cdc_mode" {
  type    = string
  default = "pg_notify"
}

variable "enable_entra_auth" {
  type    = bool
  default = true
}
