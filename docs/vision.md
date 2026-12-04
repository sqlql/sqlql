# SQLQL Vision

## Origin & Core Idea

SQLQL started from a simple idea: instead of inventing a custom query language like GraphQL and writing resolvers for every access pattern, **accept SQL itself over HTTP, execute it safely against PostgreSQL, and return JSON**.

Through experimentation in `sqlql-lab` and the Fukuoka Rubyist Kaigi 05 keynote ("SQLQL とは何だったのか" / `SQLQLtter`), this evolved into a cohesive **PostgreSQL-native CQRS + Reactive + AI-ready Web Application Framework**.

---

## Two Primary Use Cases (One Shared Core)

### 1. Standalone Web Application Framework (`sqlql new`)
Build complete web applications where PostgreSQL is the center of gravity:
- **Query**: Clients send `SELECT` queries executed inside per-request CTE sandboxes.
- **Command**: Writes are restricted to compiled `SECURITY DEFINER` stored procedures enforced by PostgreSQL role permissions.
- **Live Query (`EMIT CHANGES`)**: Clients subscribe to query result changes streamed via SSE/WebSocket backed by PostgreSQL CDC.
- **Typed Clients**: Infer TypeScript / Ruby types directly from SQL queries + PostgreSQL schema.
- **Integrated Infrastructure**: Generate local `compose.yml` and production Terraform configurations for AWS, Google Cloud, Azure, and Cloudflare.

### 2. Addon Mode for Existing Rails / Rack Apps (AI-era Admin Interface)
Mount SQLQL onto an existing Rails application (`mount SQLQL::Engine => "/admin/sqlql"`) to replace hand-built admin panels with an **AI Agent-operable management interface**:
- **Query replaces 80-90% of admin screens**: Search, filtering, joins, and ad-hoc aggregations without building CRUD views, guarded by column security labels (`public` / `internal` / `confidential` / `pii`) and row-level policies.
- **Explicit Commands for mutations**: Expose only approved admin operations (e.g., cancel order, suspend user), backed either by stored procedures or existing Rails services/models (preserving validations, callbacks, and external API calls).
- **Zero-config MCP Server**: Automatically expose a 3-tool MCP server (`describe_schema`, `query`, `run_command`) derived directly from the declared schema, labels, and commands.
- **Human-in-the-loop & Auditability**: Support two-step confirmation for destructive commands and mandatory `Why` audit trails.

---

## Core Pillars

### 1. Safe SQL Query Engine (CTE Sandbox + Multi-layered Defense)
- **AST validation** (swappable parser adapter): single `SELECT` only, no mutations (including CTE `DELETE ... RETURNING`), no schema-qualified references, scope-aware table whitelist.
- **CTE Sandbox**: Wraps permitted tables with column projection + row-level policy (`->(ctx, q)` using `q.literal`) and session-derived virtual CTEs (e.g., `myself(user_id)`).
- **Label-based Column Authorization**: Tag columns with labels (`public`, `internal`, `confidential`, `pii`) and authorize by actor/agent role (inspired by BigQuery Policy Tags).
- **Resource Guards**: Read-only DB role, `statement_timeout`, `max_rows`, `max_response_bytes`, sanitized DB errors.

### 2. CQRS Command Layer
- Direct `INSERT` / `UPDATE` / `DELETE` is revoked from application sessions.
- **StoredProc Backend (Standalone)**: Ruby DSL (explicit block args, no `instance_eval`) compiles to `SECURITY DEFINER` PostgreSQL functions with locked `search_path` and explicit `GRANT EXECUTE`.
- **Ruby/Service Backend (Rails Addon)**: Wraps existing domain services with typed parameters, authorization, confirmation, and audit logging.

### 3. Reactive Live Query (`EMIT CHANGES` + CDC)
- Bring ksqlDB / Norikra style `EMIT CHANGES` streams to PostgreSQL.
- Pluggable CDC architecture that scales without changing application code:
  1. `pg_notify` (`LISTEN/NOTIFY` + trigger): zero-config local dev & small deployments without DB restart.
  2. `pg_logical` (PostgreSQL WAL `pgoutput`): true DB-level CDC with ordering and no trigger overhead.
  3. Split Ingest / Fanout: single CDC worker pushing to a broker (Redis/Valkey, NATS, Pub/Sub, Cloudflare Durable Objects) feeding horizontally scaled web nodes.

### 4. `Why`-attached Auditability for Humans and AI Agents
- Every Query and Command accepts (and can require via policy) a **`why`** field explaining execution intent (`X-SQLQL-Why` header in HTTP, required `why` parameter in MCP tools).
- Recorded into a structured audit log (`request_id`, `actor`, `agent_id`, `why`, `sql` / `command`, `tables`, `row_count`, `duration_ms`, `executed_at`)—which itself can be queried via SQLQL.
- Correlated with PostgreSQL observability (`pg_stat_activity` / slow query logs) via a safe `/* sqlql_req=<uuid> */` tag (never raw untrusted `why` text).

### 5. PostgreSQL-native & Managed Cloud First
- Designed specifically for PostgreSQL rather than lowest-common-denominator multi-DB abstractions.
- First-class compatibility with **Amazon RDS / Aurora PostgreSQL**, **Cloud SQL**, **Azure Database for PostgreSQL Flexible Server**, and **Cloudflare (Workers + Hyperdrive + Durable Objects + external PG)**.
- Stateless CTE execution works cleanly through **RDS Proxy / PgBouncer** transaction pooling; Read/Write/CDC endpoints separate cleanly onto Aurora Reader/Writer.

### 6. Spinelable Design
- Because SQLQL pushes data modeling and query execution into PostgreSQL, the Ruby core needs **zero dynamic metaprogramming**.
- Keeping `lib/sqlql/core/` **Spinelable** (compilable by `matz/spinel`) lets the framework run productively on CRuby today while keeping a direct path to standalone native binaries (binding `libpq` / `libpg_query` via Spinel FFI) and `wasm32-wasi` edge targets tomorrow.
