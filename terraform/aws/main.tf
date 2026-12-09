terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

resource "aws_rds_cluster_parameter_group" "sqlql" {
  name        = "${var.app_name}-aurora-pg-params"
  family      = "aurora-postgresql16"
  description = "SQLQL PostgreSQL cluster parameters"

  parameter {
    name         = "rds.logical_replication"
    value        = var.cdc_mode == "pg_logical" ? "1" : "0"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "max_slot_wal_keep_size"
    value        = tostring(var.max_slot_wal_keep_size_mb)
    apply_method = "immediate"
  }
}

resource "aws_rds_cluster" "sqlql" {
  cluster_identifier                  = "${var.app_name}-aurora"
  engine                              = "aurora-postgresql"
  engine_mode                         = "provisioned"
  database_name                       = replace(var.app_name, "-", "_")
  master_username                     = "sqlql_migrator"
  manage_master_user_password         = true
  iam_database_authentication_enabled = var.enable_iam_auth
  db_cluster_parameter_group_name     = aws_rds_cluster_parameter_group.sqlql.name
  skip_final_snapshot                 = false
}

resource "aws_ecs_task_definition" "web" {
  family                   = "${var.app_name}-web"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = "512"
  memory                   = "1024"

  container_definitions = jsonencode([
    {
      name      = "web"
      image     = var.container_image
      essential = true
      portMappings = [
        {
          containerPort = 9292
          protocol      = "tcp"
        }
      ]
      environment = [
        { name = "SQLQL_CDC_MODE", value = var.cdc_mode },
        { name = "SQLQL_READ_HOST", value = aws_rds_cluster.sqlql.reader_endpoint },
        { name = "SQLQL_WRITE_HOST", value = aws_rds_cluster.sqlql.endpoint },
        { name = "SQLQL_CDC_HOST", value = aws_rds_cluster.sqlql.endpoint },
        { name = "SQLQL_IAM_AUTH", value = tostring(var.enable_iam_auth) }
      ]
    }
  ])
}

resource "aws_ecs_task_definition" "migrator" {
  family                   = "${var.app_name}-migrator"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = "256"
  memory                   = "512"

  container_definitions = jsonencode([
    {
      name      = "migrator"
      image     = var.container_image
      essential = true
      command   = ["sh", "-c", "bundle exec sqlql db migrate && bundle exec sqlql db sync --prune"]
      environment = [
        { name = "SQLQL_WRITE_HOST", value = aws_rds_cluster.sqlql.endpoint }
      ]
    }
  ])
}
