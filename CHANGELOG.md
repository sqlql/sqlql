# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Experimental, opt-in HTTP Message Signatures (RFC 9421) for the Rack adapter: `HTTPSignature::Verifier` for request signatures (`signature_verifier:`, required for Commands by default) and `HTTPSignature::Signer` for signed JSON responses (`response_signer:`), with `ed25519` and `ecdsa-p256-sha256`. See `docs/http-message-signatures.md`.
- Opt-in Apache Arrow IPC (Stream & File) query results on `Adapters::Rack::App` (`arrow: true`), backed by a zero-dependency pure-Ruby Arrow IPC encoder/decoder (`Adapters::Arrow`) and non-`JSON_AGG` tabular execution (`Core::TabularResult`, `Core::CTEBuilder#build_tabular`, `Core::Engine#execute_tabular_query`, `Adapters::Pg::Executor#execute_tabular`). See `docs/arrow-results.md` ([#9](https://github.com/sqlql/sqlql/issues/9)).

## [0.2.1] - 2026-12-18

### Added
- Opt-in `shared_queries` on `LiveQueryManager` for sharing matching database reads within a CDC event.

## [0.2.0] - 2026-12-13

### Added
- Rack and Rails mount support for HTTP `QUERY` on read and Live Query endpoints, alongside `POST`.

### Changed
- `sqlql db sync` now rejects a missing commands directory. If no commands compile, `--prune` requires `--allow-empty-prune` to remove all managed functions.
- `sqlql new` and `sqlql g deploy` refuse to overwrite existing files or symlinks at target paths.

### Fixed
- The PostgreSQL executor serializes transactions on a shared connection to prevent concurrent requests from interleaving their statements.

## [0.1.1] - 2026-12-10

### Fixed
- `sqlql new`: Grant `USAGE ON SCHEMA public, app`, `SELECT` on `public.posts`, and `USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public` to `sqlql_writer` so scaffolded `SECURITY DEFINER` commands execute cleanly ([#1](https://github.com/sqlql/sqlql/issues/1)).
- `sqlql new` & `CommandDSL`: Set `c.language :sql` on scaffolded `create_post` command and add `returning_into` / `returning(..., into:)` to `InsertBuilder`, `UpdateBuilder`, and `DeleteBuilder` for PL/pgSQL functions ([#2](https://github.com/sqlql/sqlql/issues/2)).
- `sqlql lint`: Auto-scope `Spinelable/CoreBoundary` external `require` checks to `lib/sqlql/core/` paths so user apps do not hit false positives, and add `--[no-]core-boundary` flag ([#3](https://github.com/sqlql/sqlql/issues/3)).
- `sqlql new`: Remove `eval`/`binding` from scaffolded `app.rb` (using `Commands.create_post` + `require_relative` so `sqlql lint` passes cleanly) and wire `capture_write_lsn: true`, `executor: EXECUTOR`, and opt-in `SQLQL_DEV_TOKEN` dev authentication ([#4](https://github.com/sqlql/sqlql/issues/4)).

### Changed
- `sqlql new`: Print concise `Next steps` after scaffolding and relax `Gemfile` `puma` constraint to `>= 6.4` ([#5](https://github.com/sqlql/sqlql/issues/5)).
- `Adapters::Pg::Migrator#dump_schema`: Normalize PostgreSQL 18 `pg_dump` randomized `\restrict` / `\unrestrict` directives by default (`normalize: true`) for deterministic `db/schema.sql` diffs ([#5](https://github.com/sqlql/sqlql/issues/5)).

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
