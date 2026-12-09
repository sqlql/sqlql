# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

### Changed
- First stable 0.1.0 release graduating from `0.1.0.alpha1`.

## [0.1.0.alpha1] - 2026-12-10

### Added
- **Spinelable Core (`lib/sqlql/core/`)**: Zero-metaprogramming, zero-external-dependency core verified with both custom Prism AST/boundary linting (`rake lint:spinelable`) and real [`matz/spinel`](https://github.com/matz/spinel) AOT compilation (`rubocop-spinelable` & `spinel-diff`).
  - Scope-aware AST SQL validator, column security label authorization (`LabelPolicy` / `LabelAuth`), per-request CTE sandbox (`CTEBuilder`), and safe literal quoting (`Quoting`).
  - `AuditEvent` with `Why` intent tracking and safe `/* sqlql_req=<id> */` correlation tags.
  - CQRS Command layer (`CommandSpec`, `CommandRegistry`, `RubyCommand`, `StoredProcCommand`, two-step confirmation & separate-approver Human-in-the-loop `ConfirmationStore`).
  - Block-argument `CommandDSL` compiling to `SECURITY DEFINER` PostgreSQL functions (`SET search_path`, `REVOKE FROM PUBLIC`, `GRANT EXECUTE`) plus runtime `CommandSpec`.
  - `Principal`, `VerifiedClaims`, `TrustRule`, and `TrustPolicy` for deterministic OIDC / Workload Identity Federation (WIF) resolution.
  - `LiveQueryParser` (`EMIT CHANGES`), `ChangeEvent` (including `ResyncEvent`), and tenant-isolated `LiveQueryManager`.
  - `TypeInferrer` generating TypeScript `interface` and Ruby RBS `type` definitions filtered by role visibility.
- **CRuby & Spinel FFI Adapters (`lib/sqlql/adapters/`)**:
  - `PgQuery::Parser` (`pg_query` gem adapter).
  - `Pg::Executor` (`read_url`/`write_url` separation, `SET TRANSACTION READ ONLY`, `SET LOCAL statement_timeout`, `JSON_AGG` parsing, `PG::Error` sanitization, `P0001`–`P0099` domain error passthrough, LSN Read-Your-Own-Writes fallback).
  - `Pg::Migrator` (forward-only plain `.sql` migrations, SHA-256 checksums, `-- sqlql:no-transaction`, `schema.sql` dump) and `Pg::CommandSyncer` (declarative `db sync` with stale signature pruning).
  - `Pg::IamTokenProvider` (Outbound WIF passwordless DB auth: AWS RDS SigV4, Google Cloud SQL IAM, Azure Entra ID).
  - `Auth::OIDCVerifier` (pure-OpenSSL RS256/ES256 JWKS verification) and `Auth::BearerTokenAuthenticator` (SHA-256 digest + constant-time comparison).
  - `Rack::App` & `Rack::SSE` (`POST /sqlql`, `/sqlql/commands/:name`, Bearer auth, `X-SQLQL-Why`, `X-SQLQL-LSN`/`X-SQLQL-Min-LSN`, `max_response_bytes`, Origin guard, SSE streaming).
  - `MCP::Server` & `MCP::StdioTransport` (auto-generated `describe_schema`, `query`, `run_command` tools over JSON-RPC 2.0).
  - `Rails::SchemaImporter`, `Rails::CurrentUserBridge`, and `Rails::Mount`.
  - `CDC::PgNotify`, `CDC::PgLogical` (PG 17+ `failover` slot auto-recovery + pure-Ruby binary `pgoutput` decoder), and `CDC::InMemoryBroker`.
  - `SpinelFFI::LibpqExecutor` & `SpinelFFI::LibpgQueryParser` for standalone Spinel native binaries.
- **CLI, Generators & Multi-Cloud Terraform**:
  - `sqlql` CLI (`version`, `lint`, `new`, `g deploy`, `db migrate`, `db sync`).
  - Reusable Terraform modules under `terraform/` for `aws`, `google_cloud`, `azure`, and `cloudflare`.
