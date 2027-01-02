# Draft for [#11](https://github.com/sqlql/sqlql/issues/11) — Rails as a SQLQL reader

The existing `Rails::Mount` serves queries from Rails. This prototype goes in
the other direction: a Rails application supplies an unloaded Active Record
relation, and SQLQL executes it under SQLQL's own schema, row policies, and
column label authorization. Per the December 23 issue comments, writes remain
on the explicit Command API.

## Prototype implementation

`SQLQL::Adapters::Rails::Reader` ([`lib/sqlql/adapters/rails/reader.rb`](../../lib/sqlql/adapters/rails/reader.rb))
implements `fetch`, `subscribe`, and `verify_utc!` using Ruby stdlib only
(`net/http`, `json`, `bigdecimal`, `uri`, `openssl`) — no `activerecord` gem
dependency is added to `sqlql`.

```ruby
require "sqlql/adapters/rails/reader"

reader = SQLQL::Adapters::Rails::Reader.new(
  url: "https://sqlql.example.com/sqlql",
  token: -> { Current.sqlql_token },
  allowed_models: [Post],
  max_limit: 100
)

scope = Post.select(:id, :title).where(title: "O'Brien").order(:id).limit(5)

# One-shot read (returns string-keyed Hashes by default; pass instantiate: true for readonly models)
rows = reader.fetch(scope, why: "Dashboard list")

# Live Query over SSE (streams full row replacement on snapshot and update)
cancel = SQLQL::Adapters::Rails::Reader::Cancellation.new
reader.subscribe(scope, why: "Live dashboard", reconnect: true, cancel: cancel) do |rows, event|
  dashboard.replace(rows)
end
```

### Scope and design decisions reflected in the prototype

- **Companion client for Rails apps with PostgreSQL models**: `Relation#to_sql`
  relies on the model's PostgreSQL connection for schema metadata, dialect, and
  quoting. Apps that have only a SQLQL URL (no local model DB) are out of
  scope for this client and would require a separate Active Record connection
  adapter.
- **UTC read-connection contract (`verify_utc!`)**: Active Record emits
  offset-less UTC timestamp literals (`'2026-12-01 00:00:00'`) assuming its
  connection uses `timezone = 'UTC'`. `Reader` defaults to `verify_utc: true`,
  lazily running a zero-table, zero-function pure-literal probe that checks
  both winter (`2026-01-01`) and summer (`2026-07-01`) timestamps. Roles using
  a non-UTC zone (e.g. `Asia/Tokyo`) or a DST zone (e.g. `Europe/London`) fail
  fast with `TimezoneMismatchError` and instruct operators to run
  `ALTER ROLE <read_role> SET timezone = 'UTC'`.
- **Single-table, explicit-column, hash-filter subset**: Before dispatching any
  HTTP request, `Reader` inspects the relation and rejects missing/wildcard/fragment
  `select`, custom `FROM`, `eager_load`/`includes`/`preload`, `joins`/`left_outer_joins`,
  CTEs (`with`), `lock`, `having`, SQL annotations, raw `order` strings, and
  `where` SQL fragments/subqueries/cross-table attributes. Optional
  `allowed_models`/`allowed_tables`, `max_limit`, and `require_order` tighten
  the client-side guardrails further. The SQLQL server remains the sole security
  boundary.
- **Return format**: `fetch` and `subscribe` return string-keyed row Hashes by
  default, parsing JSON decimals with `decimal_class: BigDecimal`. Passing
  `instantiate: true` builds typed Active Record instances via
  `model.instantiate(row)` and marks each record `readonly!` so accidental
  writes raise `ActiveRecord::ReadOnlyRecord`.
  - *Server-side precision note*: `SQLQL::Adapters::Pg::Executor#parse_json_agg_result`
    currently parses PostgreSQL's `JSON_AGG` payload with default `JSON.parse`
    (Float) before `Rack::App` re-encodes it. High-precision `numeric` values
    that exceed IEEE-754 double precision therefore lose precision on the server
    round-trip even though `Reader` parses responses with `decimal_class: BigDecimal`.
- **Wire transport & SSE**:
  - Defaults to `QUERY /sqlql` with `Content-Type: application/sql`, or
    `application/json` envelope (`{"sql": ..., "why": ...}`) whenever `why:` or
    `json_envelope: true` is used (avoiding HTTP header encoding pitfalls for
    UTF-8 / multiline `why`). `method: "POST"` is configurable for proxies.
  - Per-request Bearer tokens (static String or callable `-> { ... }`) and
    `X-SQLQL-Min-LSN` / `X-Request-Id` headers.
  - Preserves HTTP status, server error message, and `x-request-id` in typed
    errors (`AuthenticationError`, `AuthorizationError`, `QueryError`,
    `HttpError`) without logging or embedding SQL literals. Never falls back to
    the model's local database.
  - `subscribe` requires `Content-Type: text/event-stream`, reassembles SSE
    frames split across arbitrary chunk/UTF-8/CRLF boundaries, cleans up the
    HTTP socket (and server-side `LiveQueryManager` subscription) on `break`,
    `max_events`, or cross-thread `Cancellation#cancel!`, and supports
    `reconnect: true` (up to `max_reconnects` in a row with exponential
    backoff, reconnecting for a fresh `snapshot`, since SQLQL emits
    no replay cursor).
- **Fixed standalone require defect**: Added the missing
  `require_relative "../../core/principal"` to `lib/sqlql/adapters/rack/app.rb`
  that the original PostgreSQL probe surfaced.

## Characterization probe results (`pg_probe_test.rb`)

`pg_probe_test.rb` records what the SQLQL server itself accepts and enforces
when fed raw Active Record PostgreSQL SQL:

| Relation | Server result |
| --- | --- |
| Explicit columns, hash filters, `IN`, ranges, `IS NULL`, `not`/`or`, `order`, `limit`/`offset`, `distinct`, `count`, `group` | 200, expected rows |
| Same relation as tenant 1 and as tenant 2 | Each sees only its own rows |
| `where(tenant_id: 2)` as tenant 1 | 200, no rows |
| Unknown bearer token | 401 |
| `select(:id, :secret)` without the `pii` label | 403 |
| `Post.where(id: 1)` (`SELECT "posts".*`) | 200, `secret` silently absent |
| `eager_load(:comments)` | 403, because it lists every column |
| `from("other_posts")`, `from("pg_catalog.pg_roles")` | 400 |
| `joins(:comments)`, `where(id: Comment.select(:post_id))` | 200, both tables' policies applied |
| SQL fragment `where("title LIKE ?", ...)`, `select("pg_sleep(0)")` | 200 (existing validator does not restrict functions) |
| `lock` (`FOR UPDATE`) | 200, no lock taken on base table |
| `EMIT CHANGES`, then inserts for both tenants | Snapshot, then update with only the subscriber's new row |

## End-to-end verification (`reader_pg_test.rb` & `test/adapters/rails_reader_test.rb`)

- `test/adapters/rails_reader_test.rb` (runs in `rake` / CI without Active Record):
  verifies 1-byte chunked SSE parsing (including split CRLF and UTF-8),
  client-side guardrails, `QUERY`/`POST`, JSON `why` envelope, `min_lsn`,
  `BigDecimal` parsing, `readonly!` instantiation, UTC & DST rejection, error
  sanitization (status + `request_id`, no SQL literal leakage), real TCP HTTP
  SSE streaming with 5-byte chunks, `break` & cross-thread `Cancellation#cancel!`
  cleanup, reconnect with fresh snapshot, `Content-Type` enforcement, and
  standalone `rack/app` require.
- `examples/rails_query/reader_pg_test.rb` (real Active Record + real PostgreSQL 18 + real HTTP + real `pg_notify` CDC):
  verifies `Reader#fetch` and `Reader#subscribe` end-to-end against a throwaway
  PostgreSQL 18 cluster (`initdb` / `pg_ctl` on a Unix socket):
  - Single-table AR relations (`=`, `IN`, `..`, `...`, `IS NULL`, `not`/`or`,
    `offset`/`limit`, `distinct`, empty `IN`, `Post.none`) and tenant isolation.
  - Real PostgreSQL roles: `Asia/Tokyo` default and `Europe/London` (DST) fail
    fast with `TimezoneMismatchError`; `ALTER ROLE ... SET timezone = 'UTC'`
    passes and matches Active Record's own query result.
  - 26 unsupported real `ActiveRecord::Relation` shapes rejected before HTTP
    dispatch; server-enforced 401/403 preserved with status and `request_id`.
  - Default Hash rows and `instantiate: true` readonly typed `Post` records.
  - Real `pg_notify` trigger -> `PgNotify` listener -> `InMemoryBroker` ->
    `LiveQueryManager` -> real HTTP SSE with 7-byte chunk splitting (splitting
    Japanese UTF-8 characters) -> tenant-isolated `update`, followed by `break`,
    cross-thread cancel, and reconnect with fresh snapshot after server drop.

## Still out of scope / not yet verified

- Prepared statements and bind parameters (`Relation#to_sql` inlines values).
- Multi-table joins on the client side (rejected in v1 by design; server already
  enforces per-table policies when enabled later).
- `pg_logical` WAL CDC transport (this test verifies `pg_notify`; the SSE wire
  contract to `Reader` is identical).
- Apps with no local PostgreSQL model database (requires a separate AR
  connection adapter).

## Reproduce from the repository root

```sh
# Unit + real local TCP HTTP tests (included in rake / CI, no Active Record needed)
bundle exec rake

# Active Record probes & real PostgreSQL + pg_notify CDC end-to-end test
# (requires activerecord, sqlite3, pg, rack, pg_query, test-unit outside the bundle)
ruby -Ilib examples/rails_query/probe_test.rb
ruby -Ilib examples/rails_query/pg_probe_test.rb
ruby -Ilib examples/rails_query/reader_pg_test.rb
```
