<p align="center">
  <img src="docs/assets/sqlql-logo.jpg" alt="SQLQL" width="220" />
</p>

<h1 align="center">SQLQL</h1>

<p align="center">
  PostgreSQL-native <strong>CQRS + Reactive + AI-ready Web Application Framework</strong> in Ruby.
</p>

SQLQL uses SQL itself as the API query language—wrapping client queries in AST-validated, CTE-sandboxed read views—while enforcing writes through `SECURITY DEFINER` stored procedures (or explicit Ruby commands in addon mode), streaming live changes via PostgreSQL CDC (`EMIT CHANGES`), and auto-exposing an auditable MCP server for AI agents.

## Two Modes, One Spinelable Core

1. **Standalone Mode (`sqlql new`)**
   Build full-stack PostgreSQL-native web applications with:
   - **Safe Query Engine**: Scope-aware AST validation, per-request CTE sandboxes, column security labels (`public` / `internal` / `confidential` / `pii`), row-level policies, `statement_timeout`, `max_rows`, and `max_response_bytes`.
   - **CQRS `CommandDSL` & Declarative `db sync`**: Block-argument Ruby DSL (zero `instance_eval`) compiling to `SECURITY DEFINER` PostgreSQL functions with locked `search_path`, `REVOKE FROM PUBLIC`, `GRANT EXECUTE`, and `P0001`–`P0099` domain error passthrough.
   - **Forward-only Migrations (`db migrate`)**: Plain PostgreSQL `.sql` files with SHA-256 checksum verification, transactional DDL (`-- sqlql:no-transaction` for `CONCURRENTLY`), and `schema.sql` snapshots.
   - **Live Query (`EMIT CHANGES`)**: Tenant-isolated Server-Sent Events (SSE) backed by `pg_notify` or `pg_logical` (`pgoutput` binary decoder) + pluggable fanout broker.
   - **Zero-secret Auth & WIF**: `Core::Principal` + `TrustPolicy` with Inbound OIDC/WIF (`OIDCVerifier` JWKS RS256/ES256, GitHub Actions / Google Cloud / K8s) and Outbound WIF passwordless DB auth (AWS RDS SigV4, Google Cloud SQL IAM, Azure Entra ID).
   - **Typed Clients & Multi-Cloud Terraform**: TypeScript / RBS type inference (`Core::TypeInferrer`) and reusable Terraform modules for `aws`, `google_cloud`, `azure`, and `cloudflare` (`sqlql g deploy`).
   - **Spinel Native Target**: `lib/sqlql/core/` compiles cleanly with [`matz/spinel`](https://github.com/matz/spinel) (`spinel diff: same`) and links `libpq` directly via `lib/sqlql/adapters/spinel_ffi/libpq.rb`.

2. **Addon / Mountable Mode (`SQLQL::Adapters::Rails::Mount`)**
   Mount SQLQL onto an existing Rails / Rack application to replace hand-built admin panels:
   - `SchemaImporter` auto-excludes credentials (`password_digest`, etc.) and auto-labels PII (`email`, `phone`, `ssn`, etc.).
   - `CurrentUserBridge` bridges existing Rails/Warden/Devise authentication to `Core::Principal`.
   - Exposes HTTP (`/`, `/commands/:name`) + auto-generated MCP server (`/mcp` HTTP & `StdioTransport`) with `describe_schema`, `query`, and `run_command` (supporting two-step confirmation & separate-approver Human-in-the-loop).

## HTTP queries

The Rack adapter accepts [HTTP QUERY (RFC 10008)](https://www.rfc-editor.org/rfc/rfc10008.html)
at `/sqlql` by default. The Rails mount delegates queries at its root to the same adapter.

```sh
curl -X QUERY "$BASE_URL/sqlql" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/sql' \
  -H 'X-SQLQL-Why: List recent posts' \
  --data 'SELECT id, title FROM posts ORDER BY id DESC LIMIT 10'
```

Send raw SQL as `application/sql` or `text/plain`, or use `application/json`
with a body such as `{"sql":"SELECT id FROM posts","why":"List posts"}`.
A missing or unsupported `Content-Type` on `QUERY` returns 415.
With Live Query enabled, append `EMIT CHANGES` to the SQL and use `curl -N`
to stream the snapshot and updates.

Use `POST` with the same body if your client, proxy, or router does not support
`QUERY`. Commands and the HTTP MCP endpoint still require `POST`.

An opt-in JSON-RPC 2.0 endpoint (`json_rpc: true`, `POST /sqlql/rpc`) exposes the
same Query and Command execution in RPC style. See [docs/json-rpc.md](docs/json-rpc.md).

## Quick CLI Commands

```bash
bundle exec sqlql new my_blog
cd my_blog
bundle exec sqlql g deploy --cloud=aws --cdc=pg_logical
bundle exec sqlql db migrate --dir=db/migrations --url="$DATABASE_URL"
bundle exec sqlql db sync --commands=db/commands --prune --url="$DATABASE_URL"
bundle exec sqlql lint
```

## Verification & Development

```bash
bundle install

# Unit tests + Real PostgreSQL 18 E2E + Spinel native libpq binary test + Spinelable AST lint
bundle exec rake

# Real Spinel compiler verification via bash0C7/rubocop-spinelable (requires `spinel` on PATH)
bundle exec rake lint:spinel
```

## Documentation

- [docs/vision.md](docs/vision.md) — Concept, use cases, and core pillars
- [docs/architecture.md](docs/architecture.md) — Module boundaries, CQRS/CDC/Cloud design, and roadmap
- [docs/http-message-signatures.md](docs/http-message-signatures.md) — Experimental HTTP Message Signatures (RFC 9421): signed Command requests and signed responses
- [docs/spinelable.md](docs/spinelable.md) — Spinelable coding conventions and two-layer verification
- [examples/fluxpinel/](examples/fluxpinel/) — Fluxpinel showcase: the unmodified `lib/sqlql/core/` AOT-compiled by Spinel, driven by a dynamic Ruby DSL in the same executable (measured vs CRuby)
- [docs/journal/2026-12-04-phase2-and-design-notes.md](docs/journal/2026-12-04-phase2-and-design-notes.md) — Design notes (Auth/WIF, CommandDSL, Forward-only migrations)
- [AGENTS.md](AGENTS.md) — Development workflow and contributor/agent guidelines

## License

MIT License. See [LICENSE.txt](LICENSE.txt).
