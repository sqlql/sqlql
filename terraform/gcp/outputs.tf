output "cloud_sql_connection_name" {
  value = google_sql_database_instance.primary.connection_name
}

output "web_service_uri" {
  value = google_cloud_run_v2_service.web.uri
}

output "migrator_job_name" {
  value = google_cloud_run_v2_job.migrator.name
}
