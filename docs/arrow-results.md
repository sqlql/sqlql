# Apache Arrow Query Results (Draft Prototype for #9)

This document describes the opt-in Apache Arrow IPC query result prototype for `sqlql` (issue #9).

## Motivation

SQLQL's default read path wraps validated queries in `SELECT JSON_AGG(t) FROM (...) t`, returning a JSON array of row objects. JSON is ideal for web applications, but for analytical consumers such as DuckDB, Polars, PyArrow, or DuckDB-WASM it adds three avoidable costs:

1. PostgreSQL serializes every row into a single JSON document and discards exact SQL types (`int2`/`int4`/`int8`, `float4`/`float8`, `numeric(p,s)`, `date`, `time`, `timestamp`, `timestamptz`, `bytea`).
2. Zero-row queries collapse to `[]`, losing column names and types.
3. Ruby parses JSON into per-row `Hash` objects before any downstream conversion.

The Arrow prototype adds a **tabular execution path** (`Core::CTEBuilder#build_tabular` + `Core::Engine#execute_tabular_query` + `Adapters::Pg::Executor#execute_tabular`) paired with a **zero-dependency pure-Ruby Apache Arrow IPC (MetadataVersion V5) encoder/decoder** (`SQLQL::Adapters::Arrow`).

## Architecture & Security Invariants

```
HTTP QUERY/POST /sqlql (Accept: application/vnd.apache.arrow.stream or ?format=arrow)
  │
  ▼
Adapters::Rack::App (FormatNegotiator)
  │
  ▼
Core::Engine#execute_tabular_query
  ├── 1. require_why check (400)
  ├── 2. Core::Validator scope-aware AST validation (400)
  ├── 3. Core::LabelAuth column label authorization (403)
  ├── 4. Core::CTEBuilder#build_tabular
  │       WITH "<sandbox_ctes>" AS (...)
  │       SELECT * FROM (<user_sql>) __sqlql_user_query [LIMIT max_rows + 1]
  ├── 5. Pg::Executor#execute_tabular (READ ONLY tx, statement_timeout, min_lsn)
  │       PG::Result#fname / #ftype / #fmod / #column_values (no JSON_AGG, no row Hashes)
  ├── 6. max_rows check (413) & AuditEvent recording
  └── 7. Adapters::Arrow.encode_stream / encode_file -> max_response_bytes check (413)
```

- **User CTE safety**: `CTEBuilder#build_tabular` always wraps the user query inside `SELECT * FROM (<sql>) __sqlql_user_query`, so user-supplied `WITH ...` CTEs nest cleanly inside SQLQL's sandbox CTEs without syntax collisions.
- **Fallback for JSON-only executors**: If the configured executor does not implement `#execute_tabular` (e.g., custom test stubs or future executors), `Engine#execute_tabular_query` transparently falls back to `#execute` plus `Core::TypeInferrer` and value-based type inference.
- **Spinelable core**: `lib/sqlql/core/tabular.rb` and the additions to `CTEBuilder` / `Engine` remain strictly Spinelable (verified by both `rake lint:spinelable` and `rake lint:spinel`).

## Opt-In Configuration

Arrow support is **disabled by default** (`arrow: false`) so existing applications see zero behavior change.

```ruby
app = SQLQL::Adapters::Rack::App.new(
  engine: engine,
  executor: pg_executor,
  arrow: true,              # opt-in (default: false)
  arrow_batch_size: 65_536  # rows per Arrow RecordBatch (default: 65_536)
)
```

## HTTP Protocol & Content Negotiation

### Wire Media Types

| Format | Media Type | Explicit Aliases (`?format=` / JSON `"format"`) |
|---|---|---|
| JSON (default) | `application/json; charset=utf-8` | `json` |
| Arrow IPC Stream | `application/vnd.apache.arrow.stream` | `arrow`, `arrow-stream`, `arrows` |
| Arrow IPC File (Feather v2) | `application/vnd.apache.arrow.file` | `arrow-file`, `feather` |

### Selection Precedence

1. **Explicit `?format=` query parameter** (e.g., `POST /sqlql?format=arrow` or `QUERY /sqlql?format=arrow-file`).
2. **Explicit JSON body `"format"` field** when `Content-Type: application/json` (e.g., `{"sql": "SELECT ...", "format": "arrow"}`).
   - Unknown format names fail closed with `400 Bad Request`.
   - If both `?format=` and body `"format"` are supplied and disagree, the server returns `400 Bad Request` (`"conflicting format parameters"`).
3. **HTTP `Accept` header (RFC 9110 §12.5.1)** when no explicit format is given:
   - Respects quality values (`q`) and specificity (`exact` > `type/*` > `*/*`).
   - Missing `Accept`, `*/*`, or equal-weight ties default to `application/json`.
   - When `Accept` excludes all supported media types (e.g. `Accept: application/xml`), returns **`406 Not Acceptable`**.

### Response & Error Conventions

- Successful responses include **`Vary: Accept`** when `arrow: true` so shared HTTP caches never mix JSON and Arrow payloads.
- All error responses (`400`, `401`, `403`, `405`, `406`, `413`, `415`, `500`) remain `application/json; charset=utf-8` with `{"error": "..."}`.
- `max_response_bytes` is enforced against the encoded Arrow binary payload (`413` on overflow).
- `X-SQLQL-Min-LSN` read-your-own-writes routing applies identically to Arrow queries.

## PostgreSQL to Apache Arrow Type Mapping

| PostgreSQL Type (OID) | Arrow Logical Type | Notes |
|---|---|---|
| `bool` (16) | `Bool` | LSB-first bit-packed values |
| `int2` (21) | `Int16` | Signed 16-bit LE |
| `int4` (23) | `Int32` | Signed 32-bit LE |
| `int8` (20) | `Int64` | Signed 64-bit LE |
| `oid` (26) | `UInt32` | Unsigned 32-bit LE |
| `float4` (700) | `Float32` (`SINGLE`) | IEEE 754 LE (`NaN`, `±Infinity` preserved) |
| `float8` (701) | `Float64` (`DOUBLE`) | IEEE 754 LE (`NaN`, `±Infinity` preserved) |
| `numeric(p, s)` (1700, `fmod > 4`, `1 <= p <= 38`, `0 <= s <= p`) | `Decimal128(p, s)` | 128-bit signed two's-complement LE; falls back to `Utf8` if `NaN`/`Infinity` appears |
| `numeric` (1700, unconstrained or `p > 38` or negative scale) | `Utf8` | Lossless text with field metadata `sqlql.pg_type=numeric` |
| `text` (25), `varchar` (1043), `bpchar` (1042), `char` (18), `name` (19) | `Utf8` | UTF-8 bytes + `Int32` offsets |
| `bytea` (17) | `Binary` | Decodes PG hex (`\x...`) and escape formats |
| `date` (1082) | `Date32` (`DateUnit::DAY`) | Signed 32-bit days since `1970-01-01` |
| `time` (1083) | `Time64` (`MICROSECOND`) | Signed 64-bit microseconds since midnight |
| `timestamp` (1114) | `Timestamp(MICROSECOND, tz=nil)` | Signed 64-bit microseconds since Unix epoch (naive) |
| `timestamptz` (1184) | `Timestamp(MICROSECOND, tz="UTC")` | Parsed from PG offset to exact UTC microseconds |
| `uuid` (2950) | `Utf8` | Canonical UUID string with field metadata `sqlql.pg_type=uuid` |
| `json` (114), `jsonb` (3802) | `Utf8` | JSON text with field metadata `sqlql.pg_type=json` / `jsonb` |
| Other / custom OIDs (enums, arrays, `inet`, `interval`, etc.) | `Utf8` | Lossless PG text representation with `sqlql.pg_type` metadata |

An unregistered OID yields `Utf8` with `sqlql.pg_type=unknown` and the original `sqlql.pg_oid`, even for an empty result. Only columns without an OID and without a known type use Ruby value inference.

Dates and timestamps use the proleptic Gregorian calendar, including BC and expanded years. If any batch contains an infinity, a timestamp outside signed 64-bit microseconds after timezone adjustment, or a time of `24:00:00`, the entire affected column uses `Utf8` with `sqlql.pg_type`. This preserves PostgreSQL text and keeps the schema consistent across batches.

JSON-only executors may supply symbol keys. A matching string key takes precedence even when its value is null or false. Bounded decimals accept scientific notation, round ties away from zero at the declared scale, and raise `EncodeError` if the rounded result exceeds the declared precision. Integers outside the column type's range and text that cannot be converted to UTF-8 also raise `EncodeError`, which the Rack adapter answers with a sanitized `500`.

Columns with zero nulls omit the physical validity bitmap (`Buffer.length = 0`), per the Arrow IPC specification. Zero-row results emit a `Schema` message (plus empty `recordBatches` in File format) so analytical clients still receive the exact column schema.

## Usage Examples

### curl + DuckDB

```sh
# Fetch an Arrow IPC stream with HTTP QUERY and inspect it in DuckDB
curl -sS -X QUERY "$BASE_URL/sqlql" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/sql" \
  -H "Accept: application/vnd.apache.arrow.stream" \
  -H "X-SQLQL-Why: Revenue cohort analysis" \
  --data "SELECT id, price, utc_ts FROM orders ORDER BY id" \
  -o orders.arrows

duckdb -c "INSTALL arrow FROM community; LOAD arrow; SELECT * FROM read_arrow('orders.arrows');"
```

### Ruby Client (`SQLQL::Adapters::Arrow`)

```ruby
require "sqlql/adapters/arrow"

table = SQLQL::Adapters::Arrow.decode_stream(response_body)
table.schema.field_names # => ["id", "price", "utc_ts"]
table.column("price")    # => ["199.95", "-0.05"]
table.to_rows            # => [{"id"=>1, ...}, ...]
```

The decoder is a lightweight reader for what SQLQL writes, not a general Arrow implementation. It raises `Arrow::DecodeError` for compressed RecordBatches, for buffers and offsets that point outside the message, and when the whole input exceeds `max_rows: 1_000_000` or `max_cells: 10_000_000`. The limits exist because input size does not bound the output: a Null column declares any length without carrying data. Raise them per call, or pass `nil` for trusted input:

```ruby
SQLQL::Adapters::Arrow.decode_stream(response_body, max_rows: 5_000_000, max_cells: nil)
```

## Live Query (`EMIT CHANGES`) Evaluation

Issue #9 asks to evaluate columnar formats for Live Query separately. In this prototype, requesting Arrow for an `EMIT CHANGES` query fails closed with **`406 Not Acceptable`** rather than silently downgrading to `text/event-stream` SSE.

Three options exist for future Live Query + Arrow support:

1. **Chunked HTTP Arrow IPC Stream (each CDC update = one `RecordBatch`)**:
   - *Pros*: Standard `application/vnd.apache.arrow.stream` framing, works over HTTP/1.1 & HTTP/2, no gRPC dependency.
   - *Cons*: SQLQL's current `LiveQueryManager` emits full query snapshots on each CDC change (not append-only deltas). Standard Arrow IPC streams concatenate batches into a single table, so consumers like DuckDB `read_arrow` would treat snapshots as appended duplicate rows unless wrapped in an envelope (e.g., custom `RecordBatch` metadata `sqlql.event=snapshot|update` or a delta schema with `_op` column). Reverse proxies may also buffer binary chunks unless `X-Accel-Buffering: no` is set.
2. **Arrow Flight SQL / Flight `DoGet` (gRPC)**:
   - *Pros*: Native ecosystem fit for BI tools and DuckDB Flight extensions, supports `FlightData.app_metadata` per batch.
   - *Cons*: Pulls in gRPC/Protobuf runtime dependencies (heavy for a zero-dependency Ruby gem) and diverges from SQLQL's HTTP/Rack transport model.
3. **Keep SSE for `EMIT CHANGES`, or add delta-mode `EMIT CHANGES`**:
   - *Recommendation*: Keep SSE for snapshot-replacement Live Queries today. If analytical streaming is desired later, introduce an explicit append/CDC-delta stream contract (e.g., `op`, `lsn`, and row columns) delivered as chunked Arrow IPC batches over HTTP/2.

## Deliberately Out of Scope

- Arrow IPC body compression (`LZ4_FRAME` / `ZSTD`).
- `LargeUtf8` / `LargeBinary` (columns exceeding 2 GiB in a single RecordBatch raise `Arrow::EncodeError`; lower `arrow_batch_size` to split batches).
- Nested Arrow types (`List` for PostgreSQL arrays, `Struct` for composite types).
- Streaming PostgreSQL results row-by-row via `PG::Connection#set_single_row_mode` or server-side cursors (the prototype buffers the bounded result set in memory so `max_rows` and `max_response_bytes` behave identically to JSON).
- Optional `red-arrow` / Arrow C Data Interface backend.
- Wiring `arrow:` through `Rails::Mount` or scaffolding in `sqlql new`.

## Open Decisions for the Reviewer

1. **Core tabular API vs. adapter-only**: This prototype adds `Core::TabularColumn`, `Core::TabularResult`, `CTEBuilder#build_tabular`, and `Engine#execute_tabular_query` (all Spinelable and verified by `rake lint:spinel`) so PostgreSQL bypasses `JSON_AGG` entirely. Should tabular execution stay in `Core`, or should an adapter-only path be preferred?
2. **Unconstrained `NUMERIC`**: Currently `numeric(p, s)` (`p <= 38`) maps to `Decimal128(p, s)`, while unconstrained `numeric` (such as `SUM(int4)` or bare `numeric` columns) maps losslessly to `Utf8` with `sqlql.pg_type=numeric`. Should there be an option (e.g. `arrow_unbounded_numeric: :utf8 | :float64 | :decimal128_38_10`)?
3. **Canonical Arrow extension types for `uuid` and `json`/`jsonb`**: Currently emitted as `Utf8` with `sqlql.pg_type` field metadata for universal compatibility. Should `uuid` use Arrow's canonical `arrow.uuid` (`FixedSizeBinary(16)`) and `json`/`jsonb` use `arrow.json`?
4. **PostgreSQL array columns**: Should 1D PostgreSQL arrays (`int4[]`, `text[]`, etc.) decode into Arrow `List` columns rather than PG array text (`Utf8`)?
5. **Streaming large exports**: For analytical queries larger than `max_rows`, should SQLQL add a chunked HTTP `Transfer-Encoding` streaming mode using PostgreSQL single-row mode / cursors (trading off `max_response_bytes` pre-checks for bounded server memory)?
6. **Optional `red-arrow` acceleration**: Is the zero-dependency pure-Ruby encoder sufficient as the default, with an optional `red-arrow` encoder plug-in later for high-throughput workloads?
