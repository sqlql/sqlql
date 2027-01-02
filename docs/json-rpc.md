# RPC-style invocation (JSON-RPC 2.0)

Status: prototype for [#10](https://github.com/sqlql/sqlql/issues/10). Opt-in, off by default. The existing JSON over HTTP endpoints are unchanged.

## What exists

Two pieces, both under `lib/sqlql/adapters/`:

- `Invocation::Dispatcher` is the protocol-agnostic invocation path. It takes an authenticated caller plus operation parameters, calls `Core::Engine`, and returns an `Invocation::Outcome` (`ok`, `confirmation_required` or `error`). The read-your-writes LSN handling lives here too.
- `JSONRPC::Handler` is a JSON-RPC 2.0 binding on top of the dispatcher. It knows nothing about HTTP, so it can sit behind stdio or a WebSocket later.

`Rack::App` mounts the handler at `POST <path>/rpc` when built with `json_rpc: true`. The existing `QUERY`/`POST <path>` and `POST <path>/commands/<name>` handlers now go through the same dispatcher, so both styles execute identically.

```ruby
SQLQL::Adapters::Rack::App.new(
  engine: engine,
  executor: executor,
  authenticator: authenticator,
  json_rpc: true,               # default false
  json_rpc_max_batch_size: 20   # default 20, 0 disables batches
)
```

## Methods

Params are always by-name objects. Positional (array) params and unknown members are refused with `-32602`.

### `sqlql.query`

| Param | Type | Notes |
|---|---|---|
| `sql` | string, required | One read-only `SELECT`, validated exactly as on `POST <path>` |
| `why` | string | Audit reason for this call. Falls back to the `X-SQLQL-Why` header |
| `min_lsn` | string | Same meaning as the `X-SQLQL-Min-LSN` header |

Result: `{ "rows": [...] }`.

```sh
curl "$BASE_URL/sqlql/rpc" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"sqlql.query","params":{"sql":"SELECT id, name FROM users","why":"ticket 42"}}'
```

### `sqlql.command`

| Param | Type | Notes |
|---|---|---|
| `name` | string, required | Registered command name |
| `args` | object | Defaults to `{}` |
| `why` | string | Audit reason for this call. Falls back to the `X-SQLQL-Why` header |
| `confirmation_token` | string | Second step of a command that requires confirmation |

Result, one of:

- `{ "result": ..., "lsn": "0/16B3748" }`. `lsn` is present when the executor captures the write LSN (the REST endpoint returns it as `x-sqlql-lsn`).
- `{ "confirmation_required": true, "confirmation_token": "...", "preview": ... }`. This is a result, not an error, matching HTTP `202` on the REST endpoint.

## Errors

A failure reported by the engine keeps its message and gains a JSON-RPC code derived from the status. The status and the request ID are always in `error.data`.

| Engine status | JSON-RPC code | Example |
|---|---|---|
| 400 | `-32602` Invalid params | invalid SQL, bad command args, missing `why`, used confirmation token |
| 403 | `-32003` | role not allowed |
| 404 | `-32004` | unknown command |
| 413 | `-32013` | `max_rows` or `max_response_bytes` exceeded |
| other 4xx | `-32000 - (status - 400)` | |
| 5xx | `-32000` | `query execution failed` (sanitized, as on REST) |

Protocol-level codes follow the specification: `-32700` Parse error, `-32600` Invalid Request, `-32601` Method not found, `-32603` Internal error.

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32003,"message":"role 'support' is not authorized to execute command 'delete_user'","data":{"status":403,"request_id":"req-1"}}}
```

## HTTP binding

Authentication, origin and media type are HTTP concerns and answer with an HTTP status in the existing `{"error": ...}` shape. Once the body reaches the handler, every outcome is a JSON-RPC response with HTTP `200`.

| Situation | Response |
|---|---|
| Not `POST` | `405` |
| Origin not allowed | `403` |
| Authentication fails, or the HTTP message signature is missing or invalid | `401` |
| `Content-Type` is not `application/json` | `415` |
| Only notifications in the body | `204`, empty body |
| Anything else, RPC errors included | `200` |

One HTTP request is authenticated once, so every call of a batch runs as the same principal.

## Policy decisions in this prototype

- **Notifications are dropped, not executed.** A request without `id` gets no response, so its sender could never see a failure or a confirmation challenge. The specification only requires that the server does not reply.
- **Batches are sequential and not atomic.** Calls run in order, each in its own transaction and with its own audit event. A failed call does not roll back or skip the others. Oversized batches are refused as a whole before anything runs.
- **Each batched call gets its own request ID**, `<request id>-<index>`, so the `sqlql_req` SQL comment and the audit event still identify one statement. A single call uses the HTTP request ID as is.
- **`max_response_bytes` applies per call.** A batch response can reach `max_batch_size` times that limit.
- **Per-call `why` wins over the header.** On the REST endpoint the header wins over the body. In a batch the specific value has to win, otherwise calls could not carry different reasons.
- **Live queries are refused** with `-32000` and `status: 501`. JSON-RPC over a single HTTP response has no place for a stream. `EMIT CHANGES` stays on the SSE endpoint.
- **`/rpc` counts as a Command endpoint for [HTTP Message Signatures](http-message-signatures.md).** Whether a batch contains a Command is not known before the body is parsed, so with `signature_required_for: :commands` (the default once a `signature_verifier:` is set) every `/rpc` request must be signed, even one that only holds queries.
- **An `id` that cannot be echoed is refused before the call runs.** `1e400` (parsed as `Infinity`) and strings that are not valid Unicode get `-32600`. A body that is not valid UTF-8 gets `-32700`.
- **An unexpected exception in one call** becomes `-32603` for that call only. The same goes for a result that JSON cannot represent. The detail goes to `rack.errors`, never to the client. Without this, a crash late in a batch would hide the results of Commands that already committed.

## Why JSON-RPC first

The issue asks to evaluate gRPC, JSON-RPC and Connect against the reactive model. The points below are from the protocol specifications. Nothing was benchmarked, and the state of Ruby server libraries for gRPC and Connect was not checked in this session.

| | JSON-RPC 2.0 | Connect | gRPC |
|---|---|---|---|
| Transport | Any; here one HTTP POST | HTTP/1.1 or HTTP/2 | HTTP/2 with trailers |
| Schema | None | Protobuf service definition | Protobuf service definition |
| Fits the Rack adapter | Yes, stdlib `json` only | Unary calls are plain POSTs, so plausibly yes | No, it needs its own HTTP/2 server |
| New dependency | None | A Protobuf runtime for the binary codec | `grpc` and Protobuf |
| Live Query | No streaming in the spec. Needs notifications over a long-lived transport | Server streaming | Server streaming |
| Already in SQLQL | Yes, the MCP adapter speaks it | No | No |

SQLQL's operations are dynamic: `sql` is free text and Commands are registered at runtime. A schema-first protocol therefore needs a generation step (Command registry to `.proto`) before a client can call anything by name. JSON-RPC needs none, and the MCP adapter already proves the shape works. That makes it the cheapest way to get the invocation layer right.

The dispatcher is the part meant to last. A Connect or gRPC binding would be a second small adapter on top of it, and server streaming there is the natural home for `EMIT CHANGES`.

## Prototype verification

At `b512b30`, the [Ruby 3.4.13 CI run](https://github.com/sqlql/sqlql/actions/runs/52230766263/job/161517832592)
reported 138 tests, 978 assertions and one omission. CI installs PostgreSQL
but has no Spinel setup step. Its log gives only the count. Running the suite
locally with PostgreSQL available and `spinel` hidden reproduced those counts
and identified the omitted test as
[`SpinelNativePgTest#test_spinel_native_binary_executes_sqlql_core_against_real_postgresql_via_libpq_ffi`](../test/integration/spinel_native_pg_test.rb#L45-L51).

With Spinel and PostgreSQL 18.7 available on Ruby 4.0.10, that test passed
all eight assertions. The full suite passed (138 tests, 986 assertions,
zero omissions), as did Spinelable lint (13 files). The JSON-RPC handler and
Rack tests passed separately (36 tests, 122 assertions). To rerun them:

```sh
bundle exec rake test 'TEST=test/adapters/*json_rpc*test.rb'
bundle exec rake TESTOPTS=-v
```

## Not done

- Live Query over RPC.
- A discovery method (`sqlql.describe`, mirroring MCP `describe_schema`) and an OpenRPC document.
- Moving the MCP adapter onto the dispatcher. It builds Core requests itself and does not pass `acting_for`.
- Passing `json_rpc:` through the Rails engine mount.
- Scaffolding in `sqlql new`.

## Open questions

1. **Method naming.** One generic `sqlql.command` with `name` in params (this prototype), or one method per Command (`commands.create_post` with the args as params)? The second reads more like RPC and suits OpenRPC discovery, but `why` and `confirmation_token` would then have to leave `params`.
2. **Atomic batches.** Should a batch of Commands be able to run in one transaction? It changes what the confirmation and audit steps mean.
3. **Notifications.** Keep dropping them, or execute Commands that need no confirmation as fire-and-forget?
4. **Error codes.** Is the status-derived table the public contract, or should SQLQL define named codes independent of HTTP?
5. **Next binding.** Connect with generated `.proto`, or JSON-RPC notifications over WebSocket, for Live Query?
