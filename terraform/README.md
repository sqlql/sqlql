# SQLQL Terraform Modules

Reusable, versioned multi-cloud Terraform modules generated and referenced by `sqlql new` / `sqlql g deploy`.

Planned targets:
- `aws/` — ECS Fargate + ALB, RDS / Aurora PostgreSQL (`rds.logical_replication`, Reader/Writer separation, RDS Proxy), Secrets Manager, ECS RunTask migration job
- `google_cloud/` — Cloud Run (SSE timeout), Cloud SQL for PostgreSQL (`cloudsql.logical_decoding`), Secret Manager, Cloud Run Jobs migration
- `azure/` — Azure Container Apps, Azure Database for PostgreSQL Flexible Server (`wal_level=logical`), Key Vault, Container Apps Jobs
- `cloudflare/` — Cloudflare Workers / Containers + Hyperdrive + Durable Objects (composed with external PostgreSQL provider)
