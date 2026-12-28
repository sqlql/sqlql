# Draft for [#11](https://github.com/sqlql/sqlql/issues/11) — Rails as a SQLQL reader

The existing Rails::Mount serves queries from Rails. This experiment goes in
the other direction. A Rails dashboard supplies an unloaded relation, and
SQLQL applies its own schema and policies. The December 23 issue comments
keep writes on the explicit Command API.

## Proposed first slice

```ruby
scope = Post.select(:id, :title).where(title: "O'Brien").order(:id).limit(5)
rows = reader.fetch(scope)
reader.subscribe(scope) { |rows| dashboard.replace(rows) }
```

These are proposed methods. The probe below exercises their wire contract.
Start with a companion client for Rails apps that already have PostgreSQL
models. Relation#to_sql uses the model's connection for schema information,
dialect and quoting. **An app with only a SQLQL URL cannot use this approach
as a drop-in database driver.** Decide whether that use case is required
before building the gem. If required, first specify how to supply column types
and primary keys (e.g. explicit model declarations), then prototype an
ActiveRecord connection adapter. A PostgreSQL wire server would still need
to handle catalog queries, session setup and binds.

* Initially support a single registered source, explicit columns, hash filters,
  stable ordering and a bounded limit. Reject joins, eager loading, locking,
  custom FROM and SQL fragments before dispatch in the client. The probe
  deliberately passes an unknown source directly to exercise server validation.
  For a strict subset, build the relation from typed options on approved models
  if the client cannot reliably recognize unsupported scopes.
* Compile once with Active Record. Send QUERY /sqlql with application/sql
  to the configured endpoint (POST can be configured for proxies). Pass
  credentials per request. Use the JSON envelope with sql and why where
  audit intent is required. Avoid logging SQL containing literal values.
  Return string-keyed hashes. Preserve errors with status and request ID.
  Never retry through the model's local database.
* For subscribe, append EMIT CHANGES and require text/event-stream. Replace
  the entire result on snapshot and update. Close on cancellation or block
  exit. Reconnect with a fresh snapshot. The server emits no replay cursor.
  A network client must assemble SSE frames across chunks. The probe reads
  the in-process Rack body's complete frames only.
* Keep writes, migrations, transactions and model persistence out of this
  API. No dependency on the JSON-RPC draft or change to Core is needed.

## Reproduce from the repository root

```sh
ruby -Ilib examples/rails_query/probe_test.rb
```

Use a standalone Ruby environment with active_record (gem activerecord
8.1.4.1), sqlite3 2.10.2, rack 3.2.9, pg_query 6.2.5 and test-unit.
The optional Rails dependencies are outside the SQLQL bundle.

On main 3c39fcc the probe passed four cases. The quoted filter reached the
wrapped query, an unknown table returned 400 before execution, a simulated
insert produced a two-row replacement after a one-row snapshot, and closing
before consuming the stream removed the subscription.

SQLite in memory supplies model metadata and generates the sample SQL.
The real Rack app, validator, CTE builder and live manager run in process.
The executor parses the wrapped SQL with pg_query and returns fixture rows.
This checks syntax and routing only. Before shipping, test PostgreSQL-generated
relations against real PostgreSQL with two principals, verify policy-filtered
rows and types, then test cancellation and fragmented frames over HTTP.
