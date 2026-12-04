# SQLQL

PostgreSQL-native **CQRS + Reactive + AI-ready Web Application Framework** in Ruby.

SQLQL uses SQL itself as the API query language—wrapping client queries in AST-validated, CTE-sandboxed read views—while enforcing writes through `SECURITY DEFINER` stored procedures (or explicit Ruby commands in addon mode) and streaming live changes via PostgreSQL CDC (`EMIT CHANGES`).

## Two Modes, One Core

1. **Standalone Mode (`sqlql new`)**
   Build full-stack PostgreSQL-native web applications with Query (CTE sandbox), Command (stored procedure compiler), Live Query (`EMIT CHANGES` via CDC), Type inference, and multi-cloud Terraform deployment generators (`aws`, `gcp`, `azure`, `cloudflare`).
2. **Addon / Mountable Mode**
   Mount SQLQL onto an existing Rails / Rack application as a safe, auditable AI Agent admin interface (HTTP + auto-generated MCP server) replacing hand-built admin panels.

## Key Principles

- **PostgreSQL-native**: First-class support for PostgreSQL and managed PostgreSQL (Amazon RDS / Aurora, Cloud SQL, Azure Flexible Server, Hyperdrive + external PG).
- **Spinelable Core**: `lib/sqlql/core/` avoids dynamic metaprogramming so the core stays compatible with both CRuby and AOT compilation via [`matz/spinel`](https://github.com/matz/spinel).
- **Auditable by Default (`Why`)**: Clients and AI agents attach execution intent (`why`) to queries and commands for structured audit logs and PostgreSQL query correlation.

## Documentation

- [docs/vision.md](docs/vision.md) — Concept, use cases, and core pillars
- [docs/architecture.md](docs/architecture.md) — Module boundaries, CQRS/CDC/Cloud design, and roadmap
- [docs/spinelable.md](docs/spinelable.md) — Spinelable coding conventions and lint rules
- [AGENTS.md](AGENTS.md) — Development workflow and contributor/agent guidelines

## Development

```bash
bundle install
bundle exec rake test
bundle exec rake lint:spinelable
```

## License

MIT License. See [LICENSE.txt](LICENSE.txt).
