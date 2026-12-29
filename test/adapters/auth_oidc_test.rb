# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "openssl"
require "rack"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/auth/oidc"
require "sqlql/adapters/rack/app"

class AuthOidcAndBearerTest < Test::Unit::TestCase
  def b64url(data)
    [data].pack("m0").tr("+/", "-_").delete("=")
  end

  def sign_rs256(key, header, payload)
    signing_input = "#{b64url(JSON.generate(header))}.#{b64url(JSON.generate(payload))}"
    sig = key.sign(OpenSSL::Digest::SHA256.new, signing_input)
    "#{signing_input}.#{b64url(sig)}"
  end

  def rsa_jwk(key, kid:)
    {
      "kty" => "RSA",
      "alg" => "RS256",
      "use" => "sig",
      "kid" => kid,
      "n" => b64url(key.n.to_s(2)),
      "e" => b64url(key.e.to_s(2))
    }
  end

  def test_oidc_verifier_validates_rs256_jwt_from_jwks_and_resolves_wif_principal
    rsa_key = OpenSSL::PKey::RSA.generate(2048)
    now = 1_700_000_000
    jwks_fetches = 0

    policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://token.actions.githubusercontent.com",
          audience: "https://sqlql.example.com",
          match: { "repository" => "acme/app" },
          role: "ci_analyst",
          actor_claim: "sub",
          actor_prefix: "wif:github:",
          context_claims: { repo: "repository" }
        )
      ]
    )

    verifier = SQLQL::Adapters::Auth::OIDCVerifier.new(
      trust_policy: policy,
      jwks_provider: lambda do
        jwks_fetches += 1
        { "keys" => [rsa_jwk(rsa_key.public_key, kid: "k1")] }
      end,
      clock: -> { now }
    )

    token = sign_rs256(
      rsa_key,
      { "alg" => "RS256", "kid" => "k1", "typ" => "JWT" },
      {
        "iss" => "https://token.actions.githubusercontent.com",
        "aud" => "https://sqlql.example.com",
        "sub" => "repo:acme/app:ref:refs/heads/main",
        "repository" => "acme/app",
        "iat" => now - 10,
        "exp" => now + 300
      }
    )

    principal = verifier.call(token)
    assert_instance_of(SQLQL::Core::Principal, principal)
    assert_equal("wif:github:repo:acme/app:ref:refs/heads/main", principal.actor)
    assert_equal("ci_analyst", principal.role)
    assert_equal({ repo: "acme/app" }, principal.context)

    # Cached JWKS avoids re-fetching
    assert_not_nil(verifier.call(token))
    assert_equal(1, jwks_fetches)

    # Rejects alg: none attack
    alg_none = "#{b64url(JSON.generate({ alg: 'none' }))}.#{b64url(JSON.generate({ iss: 'https://token.actions.githubusercontent.com', aud: 'https://sqlql.example.com', repository: 'acme/app', exp: now + 300 }))}."
    assert_nil(verifier.call(alg_none))

    # Rejects tampered signature
    parts = token.split(".")
    tampered = "#{parts[0]}.#{parts[1]}.#{b64url('bad-signature')}"
    assert_nil(verifier.call(tampered))

    # Rejects expired token
    now += 400
    assert_nil(verifier.call(token))
  end

  def test_bearer_token_authenticator_hashes_tokens_and_supports_revocation_and_expiry
    now = 1_700_000_000
    auth = SQLQL::Adapters::Auth::BearerTokenAuthenticator.new(clock: -> { now })
    principal = SQLQL::Core::Principal.new(actor: "agent:cs-bot", role: "support", context: { user_id: 1 }, auth_method: :bearer_token)

    auth.register(token_id: "tok-1", raw_token: "sqlql_tok_secret_123", principal: principal, expires_at: now + 100)

    # Raw token is never stored in digest index
    assert_false(auth.registered_digests.include?("sqlql_tok_secret_123"))

    resolved = auth.call("sqlql_tok_secret_123")
    assert_equal("agent:cs-bot", resolved.actor)
    assert_nil(auth.call("sqlql_tok_wrong"))

    # Revocation invalidates immediately
    auth.revoke("tok-1")
    assert_nil(auth.call("sqlql_tok_secret_123"))

    # Expiry check
    auth.register(token_id: "tok-2", raw_token: "sqlql_tok_short", principal: principal, expires_at: now + 10)
    assert_not_nil(auth.call("sqlql_tok_short"))
    now += 20
    assert_nil(auth.call("sqlql_tok_short"))
  end

  def test_rack_app_integrates_principal_anonymous_mode_and_origin_guard
    schema = SQLQL::Core::Schema.new(
      tables: [SQLQL::Core::TableConfig.new(name: :posts, columns: [SQLQL::Core::ColumnSpec.new(name: :id, label: :public)])],
      label_policy: SQLQL::Core::LabelPolicy.new(roles: { anonymous: :public, support: :internal })
    )
    executor = Object.new
    def executor.execute(_sql)
      [{ "id" => 1 }]
    end

    engine = SQLQL::Core::Engine.new(schema: schema, parser: SQLQL::Adapters::PgQuery::Parser.new, executor: executor)
    auth = SQLQL::Adapters::Auth::BearerTokenAuthenticator.new
    auth.register(
      token_id: "t1",
      raw_token: "good-token",
      principal: SQLQL::Core::Principal.new(actor: "agent:bot", role: "support")
    )

    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      authenticator: auth,
      allow_anonymous: true,
      allowed_origins: ["https://app.example.com"]
    )
    mock = Rack::MockRequest.new(app)

    # Unauthenticated allowed as anonymous when allow_anonymous: true
    anon = mock.post("/sqlql", "HTTP_ORIGIN" => "https://app.example.com", input: "SELECT id FROM posts")
    assert_equal(200, anon.status)

    # Disallowed Origin blocked with 403 (CSRF protection)
    bad_origin = mock.post("/sqlql", "HTTP_ORIGIN" => "https://evil.example.com", input: "SELECT id FROM posts")
    assert_equal(403, bad_origin.status)

    # Invalid Bearer token still returns 401 even when allow_anonymous: true
    bad_bearer = mock.post("/sqlql", "HTTP_AUTHORIZATION" => "Bearer nope", input: "SELECT id FROM posts")
    assert_equal(401, bad_bearer.status)

    # Valid Bearer token resolves Principal
    ok_bearer = mock.post("/sqlql", "HTTP_AUTHORIZATION" => "Bearer good-token", input: "SELECT id FROM posts")
    assert_equal(200, ok_bearer.status)
  end

  def test_oidc_verifier_multi_issuer_eddsa_es256_and_ssrf_guard
    now = 1_700_000_000
    es_key = SQLQL::Adapters::Auth::JWK::Key.generate("ES256", kid: "google-1")
    ed_key = SQLQL::Adapters::Auth::JWK::Key.generate("EdDSA", kid: "okta-1")
    http_calls = []

    policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://accounts.google.com",
          audience: "https://sqlql.example.com",
          role: "analyst",
          actor_claim: "email"
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.okta.example.com",
          audience: "https://sqlql.example.com",
          role: "admin",
          actor_claim: "sub"
        )
      ]
    )

    verifier = SQLQL::Adapters::Auth::OIDCVerifier.new(
      trust_policy: policy,
      issuers: {
        "https://accounts.google.com" => { jwks: { "keys" => [es_key.to_public_jwk] } },
        "https://idp.okta.example.com" => { jwks: { "keys" => [ed_key.to_public_jwk] } }
      },
      http_getter: lambda do |url|
        http_calls << url
        nil
      end,
      clock: -> { now }
    )

    sign_with = lambda do |key, payload, typ: "JWT"|
      hdr = { "alg" => key.effective_alg, "kid" => key.kid }
      hdr["typ"] = typ unless typ.nil?
      input = "#{b64url(JSON.generate(hdr))}.#{b64url(JSON.generate(payload))}"
      "#{input}.#{b64url(key.sign(input))}"
    end

    google_tok = sign_with.call(es_key, {
      "iss" => "https://accounts.google.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "g-1",
      "email" => "alice@example.com",
      "iat" => now - 5,
      "exp" => now + 300
    })
    p_google = verifier.verify(google_tok)
    assert_equal("alice@example.com", p_google.actor)
    assert_equal("analyst", p_google.role)

    okta_tok = sign_with.call(ed_key, {
      "iss" => "https://idp.okta.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "okta:bob",
      "iat" => now - 5,
      "exp" => now + 300
    }, typ: "at+jwt")
    p_okta = verifier.verify(okta_tok)
    assert_equal("okta:bob", p_okta.actor)
    assert_equal("admin", p_okta.role)

    # Untrusted issuer MUST be rejected without triggering any HTTP call (SSRF guard)
    evil_tok = sign_with.call(ed_key, {
      "iss" => "https://attacker.internal/metadata",
      "aud" => "https://sqlql.example.com",
      "sub" => "root",
      "iat" => now,
      "exp" => now + 300
    })
    assert_nil(verifier.verify(evil_tok))
    assert_equal([], http_calls)

    # Disallowed JWT typ (RFC 8725 type confusion) is rejected
    logout_tok = sign_with.call(ed_key, {
      "iss" => "https://idp.okta.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "okta:bob",
      "iat" => now,
      "exp" => now + 300
    }, typ: "logout+jwt")
    assert_nil(verifier.verify(logout_tok))
  end

  def test_oidc_verifier_iat_max_age_revocation_and_composite_authenticator
    now = 1_700_000_000
    ed_key = SQLQL::Adapters::Auth::JWK::Key.generate("EdDSA", kid: "k1")
    revoked = {}

    policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          role: "analyst"
        )
      ]
    )

    verifier = SQLQL::Adapters::Auth::OIDCVerifier.new(
      trust_policy: policy,
      jwks: { "keys" => [ed_key.to_public_jwk] },
      max_token_age_seconds: 600,
      leeway_seconds: 30,
      revoked_jti: ->(jti) { revoked[jti] },
      clock: -> { now }
    )

    make_tok = lambda do |payload|
      hdr = { "alg" => "EdDSA", "kid" => "k1", "typ" => "JWT" }
      input = "#{b64url(JSON.generate(hdr))}.#{b64url(JSON.generate(payload))}"
      "#{input}.#{b64url(ed_key.sign(input))}"
    end

    # Future iat beyond leeway rejected
    future_tok = make_tok.call({ "iss" => "https://idp.example.com", "aud" => "https://sqlql.example.com", "sub" => "u1", "iat" => now + 120, "exp" => now + 600 })
    assert_nil(verifier.verify(future_tok))

    # Too old iat beyond max_token_age_seconds rejected even if exp is in future
    stale_tok = make_tok.call({ "iss" => "https://idp.example.com", "aud" => "https://sqlql.example.com", "sub" => "u1", "iat" => now - 700, "exp" => now + 600 })
    assert_nil(verifier.verify(stale_tok))

    # Valid token passes, then fails after jti revocation
    good_tok = make_tok.call({ "iss" => "https://idp.example.com", "aud" => "https://sqlql.example.com", "sub" => "u1", "jti" => "jti-42", "iat" => now - 10, "exp" => now + 300 })
    assert_not_nil(verifier.verify(good_tok))
    revoked["jti-42"] = true
    assert_nil(verifier.verify(good_tok))

    # CompositeAuthenticator falls through to BearerTokenAuthenticator
    bearer = SQLQL::Adapters::Auth::BearerTokenAuthenticator.new(clock: -> { now })
    bearer.register(token_id: "b1", raw_token: "fallback-secret", principal: SQLQL::Core::Principal.new(actor: "svc:fallback", role: "viewer"))
    composite = SQLQL::Adapters::Auth::CompositeAuthenticator.new([verifier, bearer])
    assert_equal("svc:fallback", composite.call("fallback-secret").actor)
  end
end
