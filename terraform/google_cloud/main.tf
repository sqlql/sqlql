terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

resource "google_sql_database_instance" "primary" {
  name             = "${var.app_name}-pg"
  project          = var.project_id
  region           = var.region
  database_version = "POSTGRES_16"

  settings {
    tier = "db-custom-2-4096"

    database_flags {
      name  = "cloudsql.iam_authentication"
      value = var.enable_iam_auth ? "on" : "off"
    }

    database_flags {
      name  = "cloudsql.logical_decoding"
      value = var.cdc_mode == "pg_logical" ? "on" : "off"
    }

    database_flags {
      name  = "max_slot_wal_keep_size"
      value = "2048"
    }
  }
}

resource "google_cloud_run_v2_service" "web" {
  name     = "${var.app_name}-web"
  project  = var.project_id
  location = var.region

  template {
    timeout = "3600s"

    containers {
      image = var.container_image
      env {
        name  = "SQLQL_CDC_MODE"
        value = var.cdc_mode
      }
      env {
        name  = "SQLQL_IAM_AUTH"
        value = tostring(var.enable_iam_auth)
      }
    }
  }
}

resource "google_cloud_run_v2_job" "migrator" {
  name     = "${var.app_name}-migrator"
  project  = var.project_id
  location = var.region

  template {
    template {
      containers {
        image   = var.container_image
        command = ["sh", "-c"]
        args    = ["bundle exec sqlql db migrate && bundle exec sqlql db sync --prune"]
      }
    }
  }
}
