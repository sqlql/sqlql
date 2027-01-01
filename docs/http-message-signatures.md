# HTTP Message Signatures (RFC 9421)

Status: **prototype** for [#12](https://github.com/sqlql/sqlql/issues/12). Opt-in, off by default, API may still change.

A bearer token proves that the caller holds a token. An HTTP Message Signature ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) additionally proves that the caller holds a private key and that the signed parts of the message were not altered. SQLQL uses it in two directions:

- **Request signing** — mainly for Commands, which are plain API calls with side effects.
- **Response signing** — provenance for query results: a consumer can check that the bytes came from this SQLQL server.

The implementation lives in `lib/sqlql/adapters/http_signature/` (stdlib `openssl` only, no new gem dependency) and is wired into `SQLQL::Adapters::Rack::App`.

## Usage

### Verifying request signatures

```ruby
require "sqlql/adapters/http_signature"

HS = SQLQL::Adapters::HTTPSignature

keys = HS::StaticKeyResolver.new([
  HS::Key.from_pem(keyid: "billing-batch", pem: File.read("billing-batch.pub.pem")),
  HS::Key.from_jwk(jwk_hash) # OKP/Ed25519 or EC/P-256 public JWK, keyid = "kid"
])

app = SQLQL::Adapters::Rack::App.new(
  engine: engine,
  authenticator: authenticator,
  signature_verifier: HS::Verifier.new(key_resolver: keys, required_tag: "sqlql"),
  signature_required_for: :commands # default; or :all / :none
)
```

- `:commands` — Commands must be signed; Queries may be.
- `:all` — every request must be signed.
- `:none` — nothing is required, but a signature that *is* presented is still verified.

A presented-but-invalid signature is rejected with `401` in every mode. The response body is always the same generic message; the specific reason (`Verification#reason`, e.g. `:stale`, `:insufficient_coverage`) is for server-side logs only.

### Binding the signing key to the principal

Verification runs before authentication. On success the `Verification` is stored in the Rack env under `SQLQL::Adapters::Rack::App::SIGNATURE_ENV_KEY`, so a two-argument authenticator can require that the token and the key belong together:

```ruby
authenticator = lambda do |token, env|
  principal = bearer_tokens.call(token)
  signature = env[SQLQL::Adapters::Rack::App::SIGNATURE_ENV_KEY]
  return nil unless principal && signature&.keyid == key_bound_to(principal)

  principal
end
```

Without such a binding, a valid signature only says "some registered key signed this", not "the caller identified by the token signed this".

### Refusing replayed requests

Without a `replay_guard`, a captured signed request can be sent again until it goes stale (about five minutes by default). Configure one when accepting signed Commands:

```ruby
require "sqlql/adapters/pg/replay_guard"

guard = SQLQL::Adapters::Pg::ReplayGuard.new(
  connection_factory: -> { PG.connect(ENV.fetch("SQLQL_WRITE_URL")) }
)

HS::Verifier.new(key_resolver: keys, required_tag: "sqlql", replay_guard: guard)
```

- `Pg::ReplayGuard` is shared by every process using the database. Put the output of `Pg::ReplayGuard.create_table_sql` in a migration and grant the connecting role `SELECT, INSERT, DELETE` on the table (`public.sqlql_signature_nonces`, or pass `table:`). It needs its own connection to the primary. Set connection and statement timeouts in the factory. Database errors refuse the request.
- `HS::MemoryReplayGuard.new` keeps nonces in the process. Use it only with a single process; they are also lost on restart.

Both apply to every signature that is presented, including optional ones on Queries:

- Clients must send a unique `nonce`: `HS::Signer.new(key: client_key, tag: "sqlql", nonce_generator: -> { SecureRandom.uuid })`. A signature without one is refused (`:missing_nonce`).
- The nonce is used up during verification, before authentication and execution. Every retry, including one after a timeout or a `401`, has to be signed again. This stops replays; it does not make a Command idempotent.

### Signing responses

```ruby
server_key = HS::Key.from_pem(keyid: "sqlql-2026-12", pem: ENV.fetch("SQLQL_SIGNING_KEY_PEM"))

app = SQLQL::Adapters::Rack::App.new(
  engine: engine,
  response_signer: HS::Signer.new(key: server_key, tag: "sqlql")
)
```

Every JSON response (including errors) gains `content-digest`, `signature-input` and `signature`. A client checks it with the same `Verifier`:

```ruby
verifier = HS::Verifier.new(key_resolver: server_keys, required_tag: "sqlql")
verifier.verify_response(status: res.code, headers: res.headers, body: res.body).ok?
```

### Signing requests from Ruby

```ruby
signer = HS::Signer.new(key: client_key, tag: "sqlql")
headers = { "content-type" => "application/json", "authorization" => "Bearer #{token}" }
body = JSON.generate({ args: { user_id: 7 } })

headers.merge!(signer.sign_request(method: "POST", uri: command_url, headers: headers, body: body))
```

## Policy

RFC 9421 intentionally leaves "what must be signed" and "how fresh" to the application (Section 1.4). These are SQLQL's answers; all are `Verifier` options.

| Decision | Default | Why |
| --- | --- | --- |
| Algorithms | `ed25519`, `ecdsa-p256-sha256` | Ed25519 first: small, deterministic, no parameter choices. P-256 because it is what the existing `OIDCVerifier` JWKS path already handles (ES256). |
| Algorithm selection | Taken from the resolved key | A request must not choose its own verification algorithm (RFC 9421 Section 7.3.6). An `alg` parameter may only agree with the key. |
| Required request coverage | `@method`, `@authority`, `@path`, `content-digest` | Binds the signature to one Command on one host with one body. SQLQL endpoints do not use query strings, so `@query` is not required. |
| Authorization binding | `authorization` must be covered when the field is present | Stops a captured signature from being replayed under a different bearer token. |
| Body integrity | A covered `content-digest` is recomputed over the received body (`sha-256` / `sha-512`, RFC 9530) | A signature only covers fields; without this check the body would be unauthenticated. |
| Required parameters | `created` and `keyid` | Needed for freshness and key lookup. |
| Freshness | `max_age_seconds: 300`, `clock_skew_seconds: 30`, `expires` honoured | Bounds the replay window without a server-side store. |
| Audience | `required_tag:` (off by default) | The `tag` parameter keeps a signature made for another application from being accepted here. |
| Replay | `replay_guard:` (off by default) | `Pg::ReplayGuard` or `MemoryReplayGuard` accept each `keyid` + `nonce` once, remembered until `Verification#valid_until`. Any callable works: it gets the successful `Verification` and returns false to veto. |
| Multiple signatures | First label that satisfies the whole policy wins; at most `max_signatures: 4` are examined | Proxies may add their own signatures. The bound keeps verification cost predictable. |
| Required response coverage | `@status`, `content-type`, `content-digest` | Status and body are what a consumer acts on. |

### Deployment behind a TLS-terminating proxy

`@authority` and `@scheme` are read from the Rack env, which describes the internal hop. If the proxy rewrites `Host` or terminates TLS, pin the public values instead of trusting forwarded headers (RFC 9421 Appendix B.3):

```ruby
HS::Verifier.new(key_resolver: keys, authority: "api.example.com", scheme: "https")
```

## Not implemented (fails closed)

- `rsa-pss-sha512`, `rsa-v1_5-sha256`, `hmac-sha256`, `ecdsa-p384-sha384`. Keys of other types are refused when loaded.
- Component parameters (`sf`, `key`, `bs`, `tr`, `req`) and `@query-param`. A signature using them is rejected as `:unsupported_component`.
- `Accept-Signature` negotiation (RFC 9421 Section 5).
- Streaming responses: Live Query (SSE) bodies are not known up front and are sent unsigned.
- The Rails engine mount and the MCP HTTP transport do not pass these options through yet.

Rack-specific limits: field names containing `_` cannot be signed (Rack cannot tell `x_foo` from `x-foo`), and repeated fields are signed as Rack's comma-joined value.

## Open questions

1. **Key distribution (shared with #8).** `Key.from_jwk` accepts public JWKs, but the JWKS fetch-and-cache logic is still private to `OIDCVerifier`. Extracting it into a shared JWKS source would give both features one key-rotation story. Should the server also publish its response-signing keys at a JWKS endpoint?
2. **Principal binding.** The env-based binding above is a building block. A first-class form could live in `TrustPolicy`, e.g. honouring a `cnf` claim (RFC 7800) so an OIDC token names the key allowed to sign with it.
3. **Request–response binding.** A response signature currently proves "SQLQL produced this body", not "…in answer to that query". RFC 9421 Section 2.4 (`;req`) can bind the two; it needs the component-parameter support listed above.
4. **Replay protection by default.** The guards are opt-in. Should `Rack::App` refuse to start when signed Commands are required without one?
5. **Audit trail.** Recording the verified `keyid` in `Core::AuditEvent` would make "who signed this Command" queryable. That is a change to the Spinelable core, so it is left out of the prototype.
6. **Arrow results (#9).** `Content-Digest` covers arbitrary bytes, so a buffered Arrow IPC body can be signed as-is. A streamed body would need trailers or per-batch signing.
