# OIDC Authentication & Token Exchange (RFC 8693)

Status: **prototype** for [#8](https://github.com/sqlql/sqlql/issues/8). Opt-in, off by default, API may still change.

SQLQL's `main` branch already ships `Core::Principal`, `Core::TrustPolicy`, and a single-JWKS `Adapters::Auth::OIDCVerifier` (RS256/ES256). This prototype extends that foundation into a complete OIDC verification, token issuance, and [RFC 8693 OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693) layer using only Ruby's stdlib (`openssl`, `json`, `net/http`, `uri`, `securerandom`) — zero new gem dependencies, and zero changes to `lib/sqlql/core/`.

## Components

All new code lives under `lib/sqlql/adapters/auth/` (loaded via `require "sqlql/adapters/auth"`):

- **`JWK::Key` & `JWKSStore`** (`auth/jwks.rb`) — Pure-OpenSSL key handling for `RS256`, `ES256` (P-256), and `EdDSA` (Ed25519), OIDC Discovery (`/.well-known/openid-configuration` with strict issuer validation per OIDC Discovery 1.0 §4.3), TTL caching, and cooldown-protected key-rotation refresh on unknown `kid`. Designed so #8 and #12 (HTTP Message Signatures) can share one key-distribution path.
- **`OIDCVerifier` & `CompositeAuthenticator`** (`auth/oidc.rb`) — Backward-compatible upgrade adding `EdDSA`, explicit multi-issuer routing (`issuers:`), JWT `typ` allow-listing (RFC 8725), `iat` / `max_token_age_seconds` checks, optional `revoked_jti` hook, and `#verify_claims`.
- **`VerifiedToken`** (`auth/verified_token.rb`) — Lightweight verified-token wrapper (`principal`, `expires_at`, `claims`, `self_issued?`) returned by `#verify_with_metadata` on `OIDCVerifier`, `TokenIssuer`, `CompositeAuthenticator`, and `BearerTokenAuthenticator` so `TokenExchanger` can enforce lifetime bounding and scope inheritance in a single verification pass.
- **`TokenIssuer`** (`auth/token_issuer.rb`) — Signs short-lived SQLQL JWT access tokens (`typ: "at+jwt"`, RFC 9068) carrying `sqlql_role`, sanitized `sqlql_ctx`, and RFC 8693 `act` delegation claims, with optional `max_expires_at:` / `now:` lifetime clamping. Supports key rollover (`verification_keys:`) and publishes public JWKS and OIDC Discovery metadata.
- **`TokenExchanger`** (`auth/token_exchanger.rb`) — Implements `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` for both direct external-IdP-to-SQLQL exchange and delegated service-to-service exchange (`actor_token` -> nested `act` claim -> `Core::Principal#acting_for`), with audience validation, monotonic lifetime bounding, scope inheritance/attenuation, role attenuation, and audit hooks.
- **`TokenExchangeClient`** (`auth/token_exchange_client.rb`) — Pure-Ruby RFC 8693 HTTP client with thread-safe pre-expiry token caching (matching `Adapters::Pg::IamTokenProvider`) plus uncached `#exchange_once` for per-request on-behalf-of delegation.

## Usage

### 1. Multi-issuer OIDC verification with discovery

```ruby
require "sqlql/adapters/auth"

Auth = SQLQL::Adapters::Auth

trust_policy = SQLQL::Core::TrustPolicy.new(
  rules: [
    SQLQL::Core::TrustRule.new(
      issuer: "https://token.actions.githubusercontent.com",
      audience: "https://api.example.com/sqlql",
      match: { "repository" => "acme/app" },
      role: "ci_analyst",
      actor_prefix: "wif:github:",
      context_claims: { repo: "repository" }
    ),
    SQLQL::Core::TrustRule.new(
      issuer: "https://accounts.google.com",
      audience: "https://api.example.com/sqlql",
      role: "viewer",
      actor_claim: "email",
      actor_prefix: "human:",
      context_claims: { tenant_id: "tenant_id" },
      auth_method: :oidc
    )
  ]
)

oidc_verifier = Auth::OIDCVerifier.new(
  trust_policy: trust_policy,
  issuers: {
    "https://token.actions.githubusercontent.com" => { discover: true },
    "https://accounts.google.com" => { discover: true }
  }
)
```

Only issuers explicitly listed in `issuers:` are ever queried; an untrusted `iss` claim never triggers an outbound HTTP request.

### 2. Token issuance, RFC 8693 exchange & Rack endpoints

```ruby
signing_key = Auth::JWK::Key.from_pkey(
  OpenSSL::PKey.read(ENV.fetch("SQLQL_OIDC_SIGNING_KEY_PEM")),
  kid: "sqlql-2026-12"
)

token_issuer = Auth::TokenIssuer.new(
  issuer: "https://api.example.com/sqlql",
  audience: "https://api.example.com/sqlql",
  signing_key: signing_key,
  default_ttl_seconds: 300,
  max_ttl_seconds: 900
)

token_exchanger = Auth::TokenExchanger.new(
  subject_verifier: Auth::CompositeAuthenticator.new([token_issuer, oidc_verifier]),
  actor_verifier: oidc_verifier,
  token_issuer: token_issuer,
  allowed_audiences: ["https://api.example.com/sqlql"],
  allow_delegation: true,
  allowed_actor_roles: ["service_delegate"]
)

app = SQLQL::Adapters::Rack::App.new(
  engine: engine,
  path: "/sqlql",
  authenticator: Auth::CompositeAuthenticator.new([token_issuer, oidc_verifier]),
  token_exchanger: token_exchanger,
  token_issuer: token_issuer
)
```

When configured, `Rack::App` exposes:

- `POST <path>/oauth/token` — RFC 8693 token exchange (`application/x-www-form-urlencoded`, responds with `Cache-Control: no-store` and `Pragma: no-cache`).
- `GET <path>/.well-known/jwks.json` — Public JWKS (active signing key + `verification_keys`, never private parameters).
- `GET <path>/.well-known/openid-configuration` — OIDC / OAuth 2.0 discovery metadata. With a `client_authenticator:`, pass `client_auth_methods:` (e.g. `["client_secret_basic"]`) to `TokenExchanger` so that `token_endpoint_auth_methods_supported` can be published.

With neither `token_exchanger:` nor `token_issuer:` passed, all three endpoints return `404` and existing Rack behavior is unchanged.

### 3. Service-to-service client exchange

```ruby
client = Auth::TokenExchangeClient.new(
  token_endpoint: "https://api.example.com/sqlql/oauth/token",
  subject_token_provider: -> { File.read("/var/run/secrets/tokens/oidc").strip },
  audience: "https://api.example.com/sqlql"
)

bearer = client.token # cached until expires_in - refresh_margin_seconds
```

For per-request on-behalf-of delegation (where each request carries a different user token):

```ruby
res = client.exchange_once(
  subject_token: incoming_user_jwt,
  subject_token_type: Auth::TokenExchanger::TOKEN_TYPE_ID,
  actor_token: service_wif_jwt,
  actor_token_type: Auth::TokenExchanger::TOKEN_TYPE_ACCESS
)
```

## Mapping verified tokens to SQLQL roles and PostgreSQL roles

SQLQL intentionally separates two role layers:

1. **Application authorization role (`Core::Principal#role`)** — Resolved deterministically from verified OIDC claims via `Core::TrustPolicy` (and preserved in `sqlql_role` inside exchanged tokens, optionally narrowed via `role_attenuator:`). Enforced per request by `Core::LabelAuth`, `Core::CTEBuilder`, and `Core::CommandSpec#role_allowed?`.
2. **PostgreSQL connection role (`sqlql_reader` / `sqlql_app`)** — Managed by `Adapters::Pg::Executor` (optionally passwordless via `Adapters::Pg::IamTokenProvider` for AWS RDS / Cloud SQL / Azure Entra ID) so stateless CTE queries stay compatible with PgBouncer / RDS Proxy transaction pooling.

Per-request `SET LOCAL ROLE` on PostgreSQL is deliberately not enabled automatically here (see Open Question 3 below).

## Security Policy

| Decision | Default | Why |
| --- | --- | --- |
| Algorithms | `RS256`, `ES256`, `EdDSA` | Asymmetric JWS only; `none`, symmetric `HS*`, and unsupported curves fail closed. Key type must agree with header `alg`. |
| Issuer discovery | Explicit allowlist (`issuers:`) only | Prevents SSRF from attacker-controlled `iss` claims. Discovery verifies `doc["issuer"] == expected_issuer` (OIDC Discovery 1.0 §4.3). |
| Transport | HTTPS required (`allow_insecure_http: false`) | Both `JWKSStore` and `TokenExchangeClient` refuse `http://` unless explicitly enabled for local development. |
| Key rotation | `kid`-miss triggers refresh after `min_refresh_interval_seconds: 30` | Handles IdP key rotation seamlessly while bounding refresh rate against unknown-`kid` floods. Transient refresh errors keep the cached keys. |
| IdP outage | Last good keys stay usable for `max_stale_seconds: 3600` past their TTL | A failed fetch (network error, malformed response, or a `200` without a `keys` array) must not stop authentication. The cost is that a key the IdP withdraws during an outage is trusted for up to that long; set `max_stale_seconds: 0` on a `JWKSStore` to fail closed at the TTL. |
| JWT type (`typ`) | `nil`, `jwt`, `at+jwt`, `application/at+jwt` | Rejects `logout+jwt`, `secevent+jwt`, and other cross-JWT confusion tokens (RFC 8725 §3.11). |
| Delegation (`actor_token`) | Off by default (`allow_delegation: false`), `max_delegation_depth: 3` | Prevents arbitrary services from claiming on-behalf-of access unless explicitly opted in and allowed by `allowed_actor_roles` / `delegation_policy`. |
| Token lifetime bounding | `exp = min(now + ttl, subject_exp, actor_exp)`; reject `exp <= now` with `400 invalid_request` | Prevents indefinite re-exchange refresh loops, external short-lived token extension, and leeway-window resurrection (`exp <= now`). Uses one shared clock read (`now:`) per exchange; wrapped custom lambdas still enforce self-issued clamping via `TokenIssuer#verify_payload` (non-self-issued lambdas without expiry metadata cannot be clamped). |
| Scope inheritance & attenuation | Subset of `subject_token` `scope` + `allowed_scopes`; omission inherits `subject_token` scope (intersected with `allowed_scopes`) | Prevents re-exchange privilege escalation and un-scoping by omitting `scope`. Empty `scope: ""` fails closed (`400 invalid_scope`), non-string `scope` fails closed (`400 invalid_request`), and the resolved `effective_scope` is forwarded to `delegation_policy`, `role_attenuator`, and `audit_hook`. |
| `scope` is not authorization | Carried in the token and passed to hooks only | SQLQL authorizes by `role`, and `scope` never reaches `Core::Principal`. Exchanging an `admin` token with `scope=query:read` still yields role `admin`. To make a narrower `scope` mean fewer permissions in SQLQL, set `role_attenuator:`; `allowed_scopes:` alone does not do it. |
| `scope` with `allowed_scopes` | `400 invalid_scope` if neither the request nor `subject_token` has one | A token without `scope` may be read downstream as unrestricted. |
| Target audience | Only the `token_issuer` audience unless `allowed_audiences:` lists others; an omitted `audience` is checked too | SQLQL-signed tokens must not be obtainable for arbitrary services. |
| Error codes | RFC 8693 §2.2.2 / RFC 6749 §5.2 | A subject or actor token that is invalid or refused by policy is `400 invalid_request`; failed client authentication is `401 invalid_client`. |
| HTTP Message Signatures | `/oauth/token` must be signed only with `signature_required_for: :all` | It is neither a Query nor a Command. A signature that is presented but invalid is always refused. |
| Delegation audit mapping | RFC 8693 `sub` -> `acting_for`, `act.sub` -> `actor` | Preserves the end-user in `Core::AuditEvent#acting_for` and the acting service in `Core::AuditEvent#actor` across chained exchanges. |
| Context claims (`sqlql_ctx`) | Safe identifier keys + scalar/primitive-array values only | Prevents injection of arbitrary nested objects into policy context; optional `allowed_context_keys:` restricts further. |
| Token endpoint framing | Strict `application/x-www-form-urlencoded`, duplicate form keys rejected, `Cache-Control: no-store` | Complies with RFC 6749 §3.2 / §5.1 and RFC 8693 §2.1 while preventing parameter pollution. |

## Deliberately out of scope (fails closed)

- Interactive browser Authorization Code + PKCE flows and cookie session management (existing web apps / Rails apps already handle browser login; SQLQL exchanges the resulting OIDC token or bridges sessions via `Rails::CurrentUserBridge`).
- Opaque token issuance from `TokenExchanger` (currently issues self-contained JWTs; `BearerTokenAuthenticator` remains available for statically issued API keys).
- Client authentication schemes beyond a pluggable `client_authenticator:` hook (e.g. built-in `private_key_jwt` / `client_secret_basic` registry).
- Dynamic `SET LOCAL ROLE` switching in `Pg::Executor`.
- Passing `token_exchanger:` / `token_issuer:` through `Rails::Mount` or scaffolding in `sqlql new`.
- Distributed `jti` revocation storage (a `revoked_jti:` callable hook is provided; storage backend is up to the app).

## Open questions for review

1. **`client_id` in `at+jwt` tokens.** RFC 9068 §2.2 requires a `client_id` claim, which issued tokens do not carry yet. `client_authenticator:` only answers yes or no, so the server has no verified client identity to put there. Should it return the client ID, should `client_id` become a required parameter, or should such tokens use `typ: "JWT"`?
2. **Shared JWKS with #12 (HTTP Message Signatures).** `Adapters::Auth::JWKSStore` and `JWK::Key` now provide reusable JWKS fetching, OIDC discovery, and `kid`-miss rotation for `RS256` / `ES256` / `EdDSA`. Should #12 adopt `JWKSStore` directly as its key resolver?
3. **PostgreSQL `SET LOCAL ROLE` mapping.** Is application-level role enforcement (`Principal#role` -> `LabelAuth` + `CTEBuilder` + `CommandSpec`) sufficient, or should `Pg::Executor` also support an opt-in `SET LOCAL ROLE` mapped from a allowlisted `Principal#role` / `db_role` claim?
4. **Opaque vs. JWT exchanged tokens.** Self-contained `at+jwt` tokens allow stateless verification on every web node and downstream service, at the cost of needing a `revoked_jti` store for immediate revocation before `exp` (default 5 minutes). Should `TokenExchanger` also support issuing opaque tokens backed by `BearerTokenAuthenticator`?
5. **Built-in `private_key_jwt` client authentication.** Today `client_authenticator:` is a generic callable on `TokenExchanger`. Should SQLQL ship a first-class RFC 7523 `client_assertion` (`private_key_jwt`) verifier for confidential service callers?
6. **Proof-of-possession binding (`cnf`).** Combining #8 with #12 (HTTP Message Signatures) or DPoP (RFC 9449) via a `cnf.jkt` thumbprint claim in issued SQLQL tokens would prevent stolen bearer-token replay across services. Is that worth adding once #12's shape settles?
