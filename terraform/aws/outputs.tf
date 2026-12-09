output "writer_endpoint" {
  value       = aws_rds_cluster.sqlql.endpoint
  description = "Aurora PostgreSQL writer endpoint (Commands & CDC)"
}

output "reader_endpoint" {
  value       = aws_rds_cluster.sqlql.reader_endpoint
  description = "Aurora PostgreSQL reader endpoint (Stateless CTE Queries)"
}

output "web_task_definition_arn" {
  value = aws_ecs_task_definition.web.arn
}

output "migrator_task_definition_arn" {
  value = aws_ecs_task_definition.migrator.arn
}
