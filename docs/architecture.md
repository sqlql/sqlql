# SQLQL Architecture

## Package & Directory Structure

`sqlql` starts as a single Ruby gem with strict internal module boundaries so sub-gems (`sqlql-core`, `sqlql-cdc`, `sqlql-rails`, etc.) can be extracted later without rewriting domain code.

```
sqlql/
├── exe/
│   └── sqlql                    # CLI (`sqlql new`, `sqlql g deploy`, `sqlql lint`, ...)
├── lib/
│   ├── sqlql.rb                 # Full CRuby entrypoint
│   └── sqlql/
│       ├── version.rb
│       ├── core/                # [SPINELABLE] Zero CRuby gem deps, zero metaprogramming
│       │   ├── quoting.rb       # Safe SQL literal quoting
│       │   ├── parser.rb        # Parser interface & ParseError (no pg_query require)
│       │   ├── schema.rb        # Typed TableConfig / ColumnLabel / Policy structures
│       │   ├── validator.rb     # Scope-aware AST validation
│       │   ├── label_auth.rb    # Column label authorization
│       │   ├── cte_builder.rb   # CTE sandbox, JSON_AGG & tabular query wrapper
│       │   ├── tabular.rb       # Column-oriented TabularColumn / TabularResult value objects
│       │   ├── command_dsl.rb   # Block-arg Command DSL & StoredProc SQL compiler
│       │   ├── audit.rb         # AuditEvent value object & Why validation
│       │   ├── engine.rb        # Transport-agnostic Query/Command execution pipeline
│       │   └── type_inferrer.rb # SQL + Schema -> Ruby / TypeScript type generation
│       ├── adapters/            # Runtime-specific bindings (exempt from Spinelable core gate)
│       │   ├── arrow/           # Pure-Ruby Apache Arrow IPC (V5) Stream & File encoder/decoder
│       │   ├── pg_query/        # CRuby `pg_query` gem adapter
│       │   ├── pg/              # CRuby `pg` gem executor & connection pool
│       │   ├── cdc/             # pg_notify / pg_logical (pgoutput) / fanout brokers
│       │   ├── rack/            # Rack HTTP + SSE endpoint
│       │   ├── http_signature/  # HTTP Message Signatures (RFC 9421) verifier & signer
│       │   ├── rails/           # Rails Engine mount + schema import + Ruby commands
│       │   ├── mcp/             # Auto-generated MCP server (describe_schema/query/run_command)
│       │   └── spinel_ffi/      # Future: libpq / libpg_query FFI adapters for matz/spinel
│       ├── generators/          # `sqlql new` & `sqlql g deploy` templates
│       └── cli/                 # CLI commands & Spinelable linter
├── terraform/                   # Reusable versioned Terraform modules
│   ├── aws/
│   ├── google_cloud/
│   ├── azure/
│   └── cloudflare/
├── docs/
└── test/
```

---

## Database Roles & Managed PostgreSQL Topology

SQLQL separates database privileges into four logical roles (compatible with both vanilla PostgreSQL and `rds_superuser` / `cloudsqlsuperuser`):

| Role | Privileges | Purpose |
|---|---|---|
| `sqlql_migrator` | Schema DDL, `CREATE FUNCTION`, member of `sqlql_writer` | Migration & stored procedure deployment job |
| `sqlql_writer` | Table `INSERT/UPDATE/DELETE` (no direct app login) | `OWNER` of `SECURITY DEFINER` command functions |
| `sqlql_reader` | `SELECT` only on permitted raw tables | Stateless Query execution (can point to Aurora Reader / RDS Proxy) |
| `sqlql_app` | `sqlql_reader` + `EXECUTE` on permitted command functions | Command execution via stored procedures (Writer endpoint) |
| `sqlql_cdc` | `REPLICATION` (vanilla PG) or `rds_replication` (RDS/Aurora) | Direct single connection to Writer for `pgoutput` WAL stream |

### Connection Endpoints
Configuration separates three endpoints from day one (defaulting to a single URL in local dev):
- `read_url` -> Read Replica / Aurora Reader / RDS Proxy (transaction pooling safe due to stateless CTEs)
- `write_url` -> Writer endpoint (Command execution & audit log writes)
- `cdc_url` -> Direct Writer connection (bypasses RDS Proxy / PgBouncer for `LISTEN` or Logical Replication)

---

## CDC & Live Query (`EMIT CHANGES`) Scaling Model

CDC separates **Ingest** (capturing DB changes) from **Fanout** (pushing SSE/WebSocket updates to clients):

1. **Single-node / Dev**:
   - `pg_notify` (trigger + `LISTEN/NOTIFY`, no DB restart needed) OR `pg_logical` (`pgoutput` direct)
   - In-process fanout directly to SSE connections.
2. **Multi-node / Production**:
   - Dedicated single `sqlql-cdc` worker holds the PostgreSQL Logical Replication slot (monitoring `max_slot_wal_keep_size` to prevent WAL disk exhaustion).
   - Publishes change events to a fanout broker (Valkey/Redis, NATS, Google Cloud Pub/Sub, or Cloudflare Durable Objects).
   - Multiple stateless `sqlql-web` nodes subscribe to the broker and push to connected SSE/WebSocket clients.

---

## Sharing Live Query reads

A manager can share a database read across subscriptions within one call to
`handle_change`, including a resync. Register exact, trusted queries whose
results can safely be reused for the duration of that event.

```ruby
sql = "SELECT id, status FROM orders ORDER BY id EMIT CHANGES"
manager = SQLQL::Core::LiveQueryManager.new(engine: engine, shared_queries: [sql])
```

The default list is empty. SQLQL strips the trailing `EMIT CHANGES` clause
when matching. Keep volatile queries such as `random()`, session-dependent
views and policies, and queries that need a fresh database snapshot per
subscriber off this list. SQLQL cannot infer volatility from SQL text alone.

Each subscription still gets its own initial read. For an update, the engine
validates and authorizes every request. It shares successful reads only when
SQL, role, context, actor, acting_for, min_lsn and policy-expanded SQL match.
The database comment identifies the first request. Application audit events
retain each subscriber's request ID and reason, including for unchanged rows.
Each subscriber compares the result with its own previous rows and receives
an independent copy on change. Other processes and later events read again.

## Multi-Cloud Terraform Generator Design

`sqlql new` and `sqlql g deploy` follow a **two-layer Terraform pattern** to avoid template rot:

1. **Thin generated root files** inside the user's app (`infra/<cloud>/main.tf`, `variables.tf`, `outputs.tf`) — readable, editable, and synced with app settings (e.g., enabling `cdc: :pg_logical` toggles DB logical replication flags automatically).
2. **Versioned Terraform modules** under `terraform/<cloud>/` handling the error-prone SQLQL wiring:
   - Per-role secret injection (`reader` / `app` / `migrator` / `cdc`)
   - One-shot migration & stored procedure deploy jobs (ECS RunTask / Cloud Run Jobs / Container Apps Jobs)
   - Logical replication DB parameter groups
   - Long-lived SSE timeout settings on load balancers / serverless runtimes
   - Decoupled `--cloud` (compute) and `--db` (PostgreSQL provider) so Cloudflare Workers + Hyperdrive + Durable Objects composes cleanly with RDS / Cloud SQL / Neon.

---

## Implementation Roadmap (Phased MVP)

- **Phase 1: Spinelable Core & Lint** *(Completed)*
  - `Quoting`, `Parser` interface, `Schema`, `Validator`, `LabelAuth`, `CTEBuilder`, `Audit`, `Engine` in `lib/sqlql/core/` with zero metaprogramming.
  - `rake lint:spinelable` (Prism AST + core boundary checker) and `rubocop-spinelable` (`rake lint:spinel`).
- **Phase 2: CRuby Adapters + Addon Mode (MCP & Rails)** *(Completed)*
  - `pg_query` / `pg` / `rack` adapters with `read_url` / `write_url` separation and `Why` audit logging.
  - Auto-generated MCP server (`describe_schema`, `query`, `run_command`, HTTP + stdio) + Rails mountable adapter (`SchemaImporter`, `CurrentUserBridge`, `RubyCommand`).
- **Phase 3: Standalone CQRS, Auth/WIF, Migrations & CDC** *(Completed)*
  - Block-arg `CommandDSL` + `SECURITY DEFINER` stored procedure compiler & declarative `CommandSyncer` (`db sync`), Forward-only `Migrator` (`db migrate`).
  - `Principal` + Inbound OIDC/WIF (`TrustPolicy`, `OIDCVerifier`, `BearerTokenAuthenticator`, separate-approver confirmation) + Outbound WIF (`IamTokenProvider` for AWS / Google Cloud / Azure).
  - `EMIT CHANGES` Live Query + `pg_notify` / `pg_logical` (`pgoutput` binary decoder) + `InMemoryBroker` + Rack SSE.
- **Phase 4: Generator, Terraform & Typegen** *(Completed)*
  - `sqlql new` & `sqlql g deploy` (local `compose.yml` + reusable Terraform modules for `aws`, `google_cloud`, `azure`, `cloudflare`).
  - SQL + Schema type inference (`Core::TypeInferrer`) for TypeScript & Ruby RBS.
- **Phase 5: Spinel Native Target** *(Completed)*
  - Verified all 13 `lib/sqlql/core/` files directly with `matz/spinel` (`rubocop-spinelable` 0 offenses, `spinel-diff: same`).
  - Built `lib/sqlql/adapters/spinel_ffi/` (`libpq` direct Spinel FFI executor + `libpg_query` JSON AST translator) and verified a standalone Spinel-compiled native binary executing against PostgreSQL 18.
