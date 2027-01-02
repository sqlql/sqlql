# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "sqlql/adapters/auth"

class AuthTokenExchangeTest < Test::Unit::TestCase
  Auth = SQLQL::Adapters::Auth
  JWK = Auth::JWK

  def sign_jwt(key, payload, typ: "JWT")
    header = { "alg" => key.effective_alg, "kid" => key.kid }
    header["typ"] = typ unless typ.nil?
    signing_input = "#{Auth::Base64URL.encode(JSON.generate(header))}.#{Auth::Base64URL.encode(JSON.generate(payload))}"
    sig = key.sign(signing_input)
    "#{signing_input}.#{Auth::Base64URL.encode(sig)}"
  end

  def test_token_issuer_issues_verifies_rolls_keys_and_roundtrips_principal
    now = 1_700_000_000
    old_key = JWK::Key.generate("ES256", kid: "sqlql-2026-11")
    new_key = JWK::Key.generate("EdDSA", kid: "sqlql-2026-12")
    revoked = {}

    old_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: old_key,
      default_ttl_seconds: 300,
      max_ttl_seconds: 600,
      clock: -> { now }
    )

    principal = SQLQL::Core::Principal.new(
      actor: "user:alice",
      role: "analyst",
      context: { tenant_id: 42, region: "ap-northeast-1", tags: %w[a b] },
      auth_method: :oidc
    )

    old_token = old_issuer.issue(principal: principal, scope: "read:orders", ttl_seconds: 9999)
    # TTL clamped to max_ttl_seconds
    assert_equal(600, old_token.expires_in)

    # New issuer with old_key in verification_keys verifies both old and new tokens
    issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: new_key,
      verification_keys: [old_key.public_key],
      revoked_jti: ->(jti) { revoked[jti] },
      clock: -> { now }
    )

    jwks = issuer.jwks
    assert_equal(%w[sqlql-2026-12 sqlql-2026-11], jwks["keys"].map { |k| k["kid"] })
    jwks["keys"].each { |k| assert_false(k.key?("d")) }

    verified_old = issuer.verify(old_token.access_token)
    assert_not_nil(verified_old)
    assert_equal("user:alice", verified_old.actor)
    assert_equal("analyst", verified_old.role)
    assert_equal({ tenant_id: 42, region: "ap-northeast-1", tags: %w[a b] }, verified_old.context)
    assert_nil(verified_old.acting_for)
    assert_equal(:oidc_exchange, verified_old.auth_method)

    # Delegated principal roundtrips cleanly via sub + act
    delegated = SQLQL::Core::Principal.new(
      actor: "svc:billing",
      role: "analyst",
      context: { tenant_id: 42 },
      acting_for: "user:alice",
      auth_method: :oidc_exchange
    )
    del_token = issuer.issue(principal: delegated, extra_claims: { "iss" => "https://evil.example.com", "custom" => "ok" })
    payload = issuer.verify_payload(del_token.access_token)
    assert_equal("https://sqlql.example.com", payload["iss"])
    assert_equal("user:alice", payload["sub"])
    assert_equal({ "sub" => "svc:billing" }, payload["act"])
    assert_equal("ok", payload["custom"])

    verified_del = issuer.verify(del_token.access_token)
    assert_equal("svc:billing", verified_del.actor)
    assert_equal("user:alice", verified_del.acting_for)

    # Wrong audience rejected
    assert_nil(issuer.verify(del_token.access_token, expected_audience: "https://other.example.com"))

    # Revoked jti rejected
    revoked[del_token.jti] = true
    assert_nil(issuer.verify(del_token.access_token))
  end

  def test_token_exchanger_direct_exchange_from_external_oidc_idp
    now = 1_700_000_000
    idp_key = JWK::Key.generate("ES256", kid: "idp-1")
    sqlql_key = JWK::Key.generate("EdDSA", kid: "sqlql-1")
    audits = []

    trust_policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          role: "analyst",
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
        "https://idp.example.com" => { jwks: { "keys" => [idp_key.to_public_jwk] } }
      },
      clock: -> { now }
    )

    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: sqlql_key,
      default_ttl_seconds: 300,
      clock: -> { now }
    )

    exchanger = Auth::TokenExchanger.new(
      subject_verifier: oidc_verifier,
      token_issuer: token_issuer,
      allowed_audiences: ["https://sqlql.example.com"],
      allowed_scopes: %w[query:read commands:run],
      audit_hook: ->(ev) { audits << ev }
    )

    id_token = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "u-100",
      "email" => "alice@example.com",
      "tenant_id" => 7,
      "iat" => now - 5,
      "exp" => now + 600
    })

    result = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => id_token,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "audience" => "https://sqlql.example.com",
      "scope" => "query:read"
    })

    assert_true(result.ok?)
    assert_equal(200, result.status)
    assert_equal("Bearer", result.body["token_type"])
    assert_equal(Auth::TokenExchanger::TOKEN_TYPE_ACCESS, result.body["issued_token_type"])
    assert_equal(300, result.body["expires_in"])
    assert_equal("query:read", result.body["scope"])

    principal = token_issuer.verify(result.body["access_token"])
    assert_equal("human:alice@example.com", principal.actor)
    assert_equal("analyst", principal.role)
    assert_equal({ tenant_id: 7 }, principal.context)
    assert_nil(principal.acting_for)

    # Audit hook recorded event without leaking raw tokens
    assert_equal(1, audits.length)
    assert_equal(:ok, audits.first[:outcome])
    assert_false(audits.first.values.any? { |v| v.to_s.include?(id_token) || v.to_s.include?(result.body["access_token"]) })
  end

  def test_token_exchanger_service_to_service_delegation_chaining_and_depth_limit
    now = 1_700_000_000
    idp_key = JWK::Key.generate("ES256", kid: "idp-1")
    sqlql_key = JWK::Key.generate("EdDSA", kid: "sqlql-1")

    trust_policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "user" },
          role: "analyst",
          actor_claim: "sub",
          context_claims: { tenant_id: "tenant_id" },
          auth_method: :oidc
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "service" },
          role: "service_delegate",
          actor_claim: "sub",
          auth_method: :wif
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "untrusted_service" },
          role: "readonly_worker",
          actor_claim: "sub",
          auth_method: :wif
        )
      ]
    )

    oidc_verifier = Auth::OIDCVerifier.new(
      trust_policy: trust_policy,
      jwks: { "keys" => [idp_key.to_public_jwk] },
      clock: -> { now }
    )
    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: sqlql_key,
      clock: -> { now }
    )

    # Composite allows both initial external OIDC tokens and re-exchanging SQLQL tokens
    subject_verifier = Auth::CompositeAuthenticator.new([token_issuer, oidc_verifier])

    user_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "tenant_id" => 99,
      "iat" => now,
      "exp" => now + 600
    })
    svc_a_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:billing",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })
    svc_b_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:reporting",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })
    svc_c_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:export",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })
    untrusted_svc_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:random",
      "kind" => "untrusted_service",
      "iat" => now,
      "exp" => now + 600
    })

    # Delegation fails closed by default
    no_del = Auth::TokenExchanger.new(subject_verifier: subject_verifier, token_issuer: token_issuer)
    denied = no_del.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => svc_a_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_false(denied.ok?)
    assert_equal(400, denied.status)
    assert_equal("invalid_request", denied.error)

    # Enabled delegation with allowed_actor_roles and max_delegation_depth: 2
    exchanger = Auth::TokenExchanger.new(
      subject_verifier: subject_verifier,
      actor_verifier: oidc_verifier,
      token_issuer: token_issuer,
      allow_delegation: true,
      allowed_actor_roles: ["service_delegate"],
      max_delegation_depth: 2
    )

    # Disallowed actor role is rejected
    bad_actor = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => untrusted_svc_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_equal(400, bad_actor.status)

    # Hop 1: svc:billing acting for user:alice
    hop1 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => svc_a_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(hop1.ok?)
    p1 = token_issuer.verify(hop1.body["access_token"])
    assert_equal("svc:billing", p1.actor)
    assert_equal("user:alice", p1.acting_for)
    assert_equal("analyst", p1.role)
    assert_equal({ tenant_id: 99 }, p1.context)

    # Hop 2: svc:reporting re-exchanges hop1 token
    hop2 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => hop1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "actor_token" => svc_b_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(hop2.ok?)
    payload2 = token_issuer.verify_payload(hop2.body["access_token"])
    assert_equal("user:alice", payload2["sub"])
    assert_equal({ "sub" => "svc:reporting", "act" => { "sub" => "svc:billing" } }, payload2["act"])
    p2 = token_issuer.verify(hop2.body["access_token"])
    assert_equal("svc:reporting", p2.actor)
    assert_equal("user:alice", p2.acting_for)

    # Hop 3 exceeds max_delegation_depth: 2 -> rejected
    hop3 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => hop2.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "actor_token" => svc_c_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_false(hop3.ok?)
    assert_equal(400, hop3.status)
    assert_equal("invalid_request", hop3.error)

    # Re-exchanging a delegated token WITHOUT actor_token preserves act chain & acting_for
    narrowed = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => hop1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "read:only"
    })
    assert_true(narrowed.ok?)
    p_narrow = token_issuer.verify(narrowed.body["access_token"])
    assert_equal("svc:billing", p_narrow.actor)
    assert_equal("user:alice", p_narrow.acting_for)
    assert_equal({ "sub" => "svc:billing" }, token_issuer.verify_payload(narrowed.body["access_token"])["act"])
  end

  def test_token_exchanger_validation_errors_and_role_attenuation
    now = 1_700_000_000
    sqlql_key = JWK::Key.generate("EdDSA", kid: "sqlql-1")
    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      signing_key: sqlql_key,
      clock: -> { now }
    )

    subject_verifier = lambda do |tok|
      return nil unless tok == "valid-subject"

      SQLQL::Core::Principal.new(actor: "user:alice", role: "admin", context: { tenant_id: 1 })
    end

    attenuator = lambda do |principal:, requested_scope:, requested_audience:|
      _ = requested_audience
      if requested_scope == "role:viewer"
        SQLQL::Core::Principal.new(
          actor: principal.actor,
          role: "viewer",
          context: principal.context,
          acting_for: principal.acting_for,
          auth_method: :oidc_exchange
        )
      elsif requested_scope == "role:superadmin"
        nil # never allow escalation
      else
        principal
      end
    end

    exchanger = Auth::TokenExchanger.new(
      subject_verifier: subject_verifier,
      token_issuer: token_issuer,
      client_authenticator: ->(env) { env && env["HTTP_X_CLIENT_OK"] == "1" },
      allowed_audiences: ["https://sqlql.example.com"],
      allowed_scopes: %w[role:viewer role:superadmin],
      role_attenuator: attenuator
    )

    ok_env = { "HTTP_X_CLIENT_OK" => "1" }

    # Client auth failure -> 401
    r_auth = exchanger.exchange({ "grant_type" => Auth::TokenExchanger::GRANT_TYPE }, env: {})
    assert_equal(401, r_auth.status)
    assert_equal("invalid_client", r_auth.error)

    # Unsupported grant_type -> 400
    r_grant = exchanger.exchange({ "grant_type" => "client_credentials" }, env: ok_env)
    assert_equal(400, r_grant.status)
    assert_equal("unsupported_grant_type", r_grant.error)

    # Missing subject_token -> 400 invalid_request
    r_req = exchanger.exchange({ "grant_type" => Auth::TokenExchanger::GRANT_TYPE }, env: ok_env)
    assert_equal(400, r_req.status)
    assert_equal("invalid_request", r_req.error)

    # actor_token without actor_token_type -> 400 invalid_request
    r_actor_pair = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => "valid-subject",
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => "some-actor"
    }, env: ok_env)
    assert_equal(400, r_actor_pair.status)
    assert_equal("invalid_request", r_actor_pair.error)

    # Disallowed audience -> 400 invalid_target
    r_aud = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => "valid-subject",
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "audience" => "https://other.example.com"
    }, env: ok_env)
    assert_equal(400, r_aud.status)
    assert_equal("invalid_target", r_aud.error)

    # Disallowed scope -> 400 invalid_scope
    r_scope = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => "valid-subject",
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "scope" => "unknown:scope"
    }, env: ok_env)
    assert_equal(400, r_scope.status)
    assert_equal("invalid_scope", r_scope.error)

    # Invalid subject token -> 400 invalid_request
    r_bad_sub = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => "bad",
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID
    }, env: ok_env)
    assert_equal(400, r_bad_sub.status)
    assert_equal("invalid_request", r_bad_sub.error)

    # Role attenuation downgrade succeeds
    r_down = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => "valid-subject",
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "scope" => "role:viewer"
    }, env: ok_env)
    assert_true(r_down.ok?)
    assert_equal("viewer", token_issuer.verify(r_down.body["access_token"]).role)

    # Role escalation denied -> 400 invalid_request
    r_esc = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => "valid-subject",
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "scope" => "role:superadmin"
    }, env: ok_env)
    assert_equal(400, r_esc.status)
    assert_equal("invalid_request", r_esc.error)
  end

  def test_token_exchanger_defaults_for_audience_and_missing_scope
    now = 1_700_000_000
    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      signing_key: JWK::Key.generate("EdDSA", kid: "sqlql-1"),
      clock: -> { now }
    )
    subject_token = token_issuer.issue(
      principal: SQLQL::Core::Principal.new(actor: "user:alice", role: "admin", context: {})
    ).access_token
    exchange = lambda do |params = {}, **options|
      Auth::TokenExchanger.new(subject_verifier: token_issuer, token_issuer: token_issuer, **options).exchange({
        "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
        "subject_token" => subject_token,
        "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
      }.merge(params))
    end

    # Without allowed_audiences only the issuer's own audience can be requested
    assert_true(exchange.call.ok?)
    assert_true(exchange.call({ "audience" => "https://sqlql.example.com" }).ok?)
    assert_equal("invalid_target", exchange.call({ "audience" => "https://other.example.com" }).error)

    # An omitted audience falls back to the issuer's, which must be allowed as well
    other_only = ["https://other.example.com"]
    assert_equal("invalid_target", exchange.call(allowed_audiences: other_only).error)
    assert_true(exchange.call({ "audience" => "https://other.example.com" }, allowed_audiences: other_only).ok?)

    # allowed_scopes never yields a token without any scope
    r_no_scope = exchange.call(allowed_scopes: %w[query:read])
    assert_equal([400, "invalid_scope"], [r_no_scope.status, r_no_scope.error])
    assert_equal("query:read", exchange.call({ "scope" => "query:read" }, allowed_scopes: %w[query:read]).body["scope"])
  end

  def test_token_exchange_client_caches_refreshes_and_raises_on_errors
    assert_raise(ArgumentError) do
      Auth::TokenExchangeClient.new(token_endpoint: "http://sqlql.example.com/sqlql/oauth/token")
    end

    now = 1_700_000_000
    calls = 0
    poster = lambda do |url, body, headers|
      calls += 1
      assert_equal("https://sqlql.example.com/sqlql/oauth/token", url)
      assert_equal("application/x-www-form-urlencoded", headers["Content-Type"])
      form = URI.decode_www_form(body).to_h
      assert_equal(Auth::TokenExchanger::GRANT_TYPE, form["grant_type"])
      if form["subject_token"] == "fail"
        [400, JSON.generate({ "error" => "invalid_grant", "error_description" => "expired" })]
      else
        [200, JSON.generate({ "access_token" => "tok-#{calls}", "token_type" => "Bearer", "expires_in" => 100 })]
      end
    end

    client = Auth::TokenExchangeClient.new(
      token_endpoint: "https://sqlql.example.com/sqlql/oauth/token",
      subject_token_provider: -> { "ext-oidc-jwt" },
      audience: "https://sqlql.example.com",
      refresh_margin_seconds: 20,
      http_poster: poster,
      clock: -> { now }
    )

    assert_equal("tok-1", client.token)
    assert_equal(1, calls)

    # Still cached within margin (100 - 20 = 80s)
    now += 50
    assert_equal("tok-1", client.token)
    assert_equal(1, calls)

    # Past refresh margin -> refreshes
    now += 35
    assert_equal("tok-2", client.token)
    assert_equal(2, calls)

    # Explicit invalidate forces refresh
    client.invalidate!
    assert_equal("tok-3", client.token)
    assert_equal(3, calls)

    # Error response raises ExchangeError
    err = assert_raise(Auth::TokenExchangeClient::ExchangeError) do
      client.exchange_once(subject_token: "fail")
    end
    assert_equal(400, err.status)
    assert_equal("invalid_grant", err.oauth_error)
  end

  def test_token_issuer_max_expires_at_clamps_and_rejects_non_future
    now = 1_700_000_000
    key = JWK::Key.generate("EdDSA", kid: "sqlql-1")
    issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: key,
      default_ttl_seconds: 300,
      max_ttl_seconds: 600,
      clock: -> { now }
    )
    principal = SQLQL::Core::Principal.new(actor: "user:alice", role: "analyst")

    clamped = issuer.issue(principal: principal, ttl_seconds: 300, max_expires_at: now + 60, now: now)
    assert_equal(60, clamped.expires_in)
    assert_equal(now + 60, clamped.expires_at)

    # max_expires_at is strictly an upper bound and never extends ttl_seconds
    unextended = issuer.issue(principal: principal, ttl_seconds: 60, max_expires_at: now + 300, now: now)
    assert_equal(60, unextended.expires_in)
    assert_equal(now + 60, unextended.expires_at)

    assert_raise(ArgumentError) do
      issuer.issue(principal: principal, ttl_seconds: 300, max_expires_at: now, now: now)
    end
    assert_raise(ArgumentError) do
      issuer.issue(principal: principal, ttl_seconds: 300, max_expires_at: now - 10, now: now)
    end
  end

  def test_token_exchanger_bounds_lifetime_on_reexchange_and_rejects_leeway_expired_tokens
    now = 1_700_000_000
    idp_key = JWK::Key.generate("ES256", kid: "idp-1")
    sqlql_key = JWK::Key.generate("EdDSA", kid: "sqlql-1")

    trust_policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "user" },
          role: "analyst",
          actor_claim: "sub",
          auth_method: :oidc
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "service" },
          role: "service_delegate",
          actor_claim: "sub",
          auth_method: :wif
        )
      ]
    )

    oidc_verifier = Auth::OIDCVerifier.new(
      trust_policy: trust_policy,
      jwks: { "keys" => [idp_key.to_public_jwk] },
      leeway_seconds: 30,
      clock: -> { now }
    )
    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: sqlql_key,
      default_ttl_seconds: 300,
      leeway_seconds: 30,
      clock: -> { now }
    )

    exchanger = Auth::TokenExchanger.new(
      subject_verifier: Auth::CompositeAuthenticator.new([token_issuer, oidc_verifier]),
      actor_verifier: oidc_verifier,
      token_issuer: token_issuer,
      allow_delegation: true,
      allowed_actor_roles: ["service_delegate"],
      max_delegation_depth: 3
    )

    # 1. Self-issued token re-exchange cannot extend exp beyond original exp
    user_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "iat" => now,
      "exp" => now + 600
    })

    t1 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID
    })
    assert_true(t1.ok?)
    assert_equal(300, t1.body["expires_in"])
    original_exp = t1.issued_token.expires_at
    assert_equal(now + 300, original_exp)

    now += 200
    t2 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(t2.ok?)
    assert_equal(100, t2.body["expires_in"])
    assert_equal(original_exp, t2.issued_token.expires_at)

    now += 50
    t3 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t2.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(t3.ok?)
    assert_equal(50, t3.body["expires_in"])
    assert_equal(original_exp, t3.issued_token.expires_at)

    # Wrapped lambda verifier still clamps self-issued tokens
    wrapped_exchanger = Auth::TokenExchanger.new(
      subject_verifier: ->(tok) { token_issuer.verify(tok) },
      token_issuer: token_issuer
    )
    t_wrapped = wrapped_exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t3.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(t_wrapped.ok?)
    assert_equal(50, t_wrapped.body["expires_in"])
    assert_equal(original_exp, t_wrapped.issued_token.expires_at)

    # Exact 1-second remaining boundary succeeds, then at exp (within leeway) re-exchange is rejected
    now = original_exp - 1
    t_last_sec = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(t_last_sec.ok?)
    assert_equal(1, t_last_sec.body["expires_in"])
    assert_equal(original_exp, t_last_sec.issued_token.expires_at)

    # Single clock read prevents 500 across second boundary
    tick_reads = 0
    ticking_clock = lambda do
      tick_reads += 1
      tick_reads == 1 ? (original_exp - 1) : original_exp
    end
    ticking_exchanger = Auth::TokenExchanger.new(
      subject_verifier: token_issuer,
      token_issuer: token_issuer,
      clock: ticking_clock
    )
    t_tick = ticking_exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(t_tick.ok?)
    assert_equal(1, t_tick.body["expires_in"])

    # At exp == now and exp < now (within 30s leeway), re-exchange fails closed (no ttl=1 resurrection)
    now = original_exp
    r_at_exp = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_false(r_at_exp.ok?)
    assert_equal(400, r_at_exp.status)
    assert_equal("invalid_request", r_at_exp.error)
    # Normal verify still honors leeway up to exp + 30, then rejects at exp + 31
    assert_not_nil(token_issuer.verify(t_last_sec.body["access_token"]))

    now = original_exp + 10
    r_in_leeway = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_false(r_in_leeway.ok?)
    assert_equal(400, r_in_leeway.status)
    assert_equal("invalid_request", r_in_leeway.error)

    now = original_exp + 31
    assert_nil(token_issuer.verify(t_last_sec.body["access_token"]))

    # 2. Short-lived external IdP token bounds issued TTL
    now = 1_700_001_000
    short_ext_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "iat" => now,
      "exp" => now + 45
    })
    r_short = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => short_ext_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID
    })
    assert_true(r_short.ok?)
    assert_equal(45, r_short.body["expires_in"])
    assert_equal(now + 45, r_short.issued_token.expires_at)

    # 3. Multi-hop delegation chain and actor_token expiry bounding
    long_user_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "iat" => now,
      "exp" => now + 600
    })
    svc_a_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:billing",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })
    svc_b_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:reporting",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })
    short_actor_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:ephemeral",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 90
    })
    leeway_expired_actor_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:stale",
      "kind" => "service",
      "iat" => now - 100,
      "exp" => now - 10
    })

    r_short_actor = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => long_user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => short_actor_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(r_short_actor.ok?)
    assert_equal(90, r_short_actor.body["expires_in"])
    assert_equal(now + 90, r_short_actor.issued_token.expires_at)

    r_expired_actor = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => long_user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => leeway_expired_actor_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_false(r_expired_actor.ok?)
    assert_equal(400, r_expired_actor.status)
    assert_equal("invalid_request", r_expired_actor.error)

    hop1 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => long_user_jwt,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "actor_token" => svc_a_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(hop1.ok?)
    hop1_exp = hop1.issued_token.expires_at
    assert_equal(now + 300, hop1_exp)

    now += 120
    hop2 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => hop1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "actor_token" => svc_b_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(hop2.ok?)
    assert_equal(180, hop2.body["expires_in"])
    assert_equal(hop1_exp, hop2.issued_token.expires_at)
  end

  def test_token_exchanger_enforces_scope_subset_and_inherits_on_omission
    now = 1_700_000_000
    idp_key = JWK::Key.generate("ES256", kid: "idp-1")
    sqlql_key = JWK::Key.generate("EdDSA", kid: "sqlql-1")
    seen_attenuator_scopes = []
    seen_delegation_scopes = []
    audits = []

    trust_policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "user" },
          role: "analyst",
          actor_claim: "sub",
          auth_method: :oidc
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://sqlql.example.com",
          match: { "kind" => "service" },
          role: "service_delegate",
          actor_claim: "sub",
          auth_method: :wif
        )
      ]
    )

    oidc_verifier = Auth::OIDCVerifier.new(
      trust_policy: trust_policy,
      jwks: { "keys" => [idp_key.to_public_jwk] },
      clock: -> { now }
    )
    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://sqlql.example.com",
      audience: "https://sqlql.example.com",
      signing_key: sqlql_key,
      default_ttl_seconds: 300,
      clock: -> { now }
    )

    exchanger = Auth::TokenExchanger.new(
      subject_verifier: Auth::CompositeAuthenticator.new([token_issuer, oidc_verifier]),
      actor_verifier: oidc_verifier,
      token_issuer: token_issuer,
      allowed_scopes: %w[query:read commands:run role:viewer],
      allow_delegation: true,
      allowed_actor_roles: ["service_delegate"],
      delegation_policy: lambda do |subject_principal:, actor_principal:, requested_scope:, requested_audience:|
        _ = requested_audience
        seen_delegation_scopes << requested_scope
        SQLQL::Core::Principal.new(
          actor: actor_principal.actor,
          role: subject_principal.role,
          context: subject_principal.context,
          acting_for: subject_principal.acting_for || subject_principal.actor,
          auth_method: :oidc_exchange
        )
      end,
      role_attenuator: lambda do |principal:, requested_scope:, requested_audience:|
        _ = requested_audience
        seen_attenuator_scopes << requested_scope
        principal
      end,
      audit_hook: ->(ev) { audits << ev }
    )

    id_token = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "iat" => now,
      "exp" => now + 600
    })
    svc_jwt = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "svc:worker",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })

    # 1. Mint self-issued token with narrow scope `query:read`
    t1 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => id_token,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "scope" => "query:read"
    })
    assert_true(t1.ok?)
    assert_equal("query:read", t1.body["scope"])

    # Escalating to commands:run or union is rejected
    r_esc1 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "commands:run"
    })
    assert_false(r_esc1.ok?)
    assert_equal(400, r_esc1.status)
    assert_equal("invalid_scope", r_esc1.error)

    r_esc2 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "query:read commands:run"
    })
    assert_false(r_esc2.ok?)
    assert_equal(400, r_esc2.status)
    assert_equal("invalid_scope", r_esc2.error)

    # Omitting scope inherits `query:read` (cannot strip restriction) and forwards to hooks/audit
    seen_attenuator_scopes.clear
    seen_delegation_scopes.clear
    audits.clear
    t2 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "actor_token" => svc_jwt,
      "actor_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(t2.ok?)
    assert_equal("query:read", t2.body["scope"])
    assert_equal("query:read", token_issuer.verify_payload(t2.body["access_token"])["scope"])
    assert_equal(["query:read"], seen_delegation_scopes)
    assert_equal(["query:read"], seen_attenuator_scopes)
    assert_equal("query:read", audits.last[:scope])

    # Subsequent re-exchange of t2 still cannot escalate to commands:run
    r_esc3 = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t2.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "commands:run"
    })
    assert_equal(400, r_esc3.status)
    assert_equal("invalid_scope", r_esc3.error)

    # Wrapped lambda verifier still enforces scope inheritance and subset check
    wrapped_exchanger = Auth::TokenExchanger.new(
      subject_verifier: ->(tok) { token_issuer.verify(tok) },
      token_issuer: token_issuer,
      allowed_scopes: %w[query:read commands:run]
    )
    r_wrapped_esc = wrapped_exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "commands:run"
    })
    assert_equal(400, r_wrapped_esc.status)
    assert_equal("invalid_scope", r_wrapped_esc.error)

    r_wrapped_omit = wrapped_exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t1.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(r_wrapped_omit.ok?)
    assert_equal("query:read", r_wrapped_omit.body["scope"])

    # 2. Downscoping succeeds and further narrowing / equal re-exchange succeeds
    t_wide = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => id_token,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "scope" => "query:read commands:run"
    })
    assert_true(t_wide.ok?)

    t_narrow = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t_wide.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "query:read"
    })
    assert_true(t_narrow.ok?)
    assert_equal("query:read", t_narrow.body["scope"])

    t_same = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t_narrow.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "query:read"
    })
    assert_true(t_same.ok?)
    assert_equal("query:read", t_same.body["scope"])

    r_re_widen = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => t_narrow.body["access_token"],
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "commands:run"
    })
    assert_equal(400, r_re_widen.status)
    assert_equal("invalid_scope", r_re_widen.error)

    # 3. External IdP access_token scope enforcement & intersection on omission
    ext_scoped = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "scope" => "query:read",
      "iat" => now,
      "exp" => now + 600
    })
    r_ext_esc = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_scoped,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "commands:run"
    })
    assert_equal(400, r_ext_esc.status)
    assert_equal("invalid_scope", r_ext_esc.error)

    r_ext_ok = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_scoped,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "query:read"
    })
    assert_true(r_ext_ok.ok?)
    assert_equal("query:read", r_ext_ok.body["scope"])

    # Mixed external scopes intersect with allowed_scopes when params["scope"] is omitted
    ext_mixed = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "scope" => "openid profile query:read",
      "iat" => now,
      "exp" => now + 600
    })
    r_ext_intersect = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_mixed,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_true(r_ext_intersect.ok?)
    assert_equal("query:read", r_ext_intersect.body["scope"])

    ext_disjoint = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "scope" => "openid profile",
      "iat" => now,
      "exp" => now + 600
    })
    r_ext_disjoint = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_disjoint,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_equal(400, r_ext_disjoint.status)
    assert_equal("invalid_scope", r_ext_disjoint.error)

    # 4. Empty string scope and non-string scope fail closed
    ext_empty_scope = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "scope" => "",
      "iat" => now,
      "exp" => now + 600
    })
    r_empty_req = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_empty_scope,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      "scope" => "query:read"
    })
    assert_equal(400, r_empty_req.status)
    assert_equal("invalid_scope", r_empty_req.error)

    r_empty_omit = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_empty_scope,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_equal(400, r_empty_omit.status)
    assert_equal("invalid_scope", r_empty_omit.error)

    ext_bad_scope_type = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://sqlql.example.com",
      "sub" => "user:alice",
      "kind" => "user",
      "scope" => 123,
      "iat" => now,
      "exp" => now + 600
    })
    r_bad_type = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => ext_bad_scope_type,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ACCESS
    })
    assert_equal(400, r_bad_type.status)
    assert_equal("invalid_request", r_bad_type.error)

    r_bad_param = exchanger.exchange({
      "grant_type" => Auth::TokenExchanger::GRANT_TYPE,
      "subject_token" => id_token,
      "subject_token_type" => Auth::TokenExchanger::TOKEN_TYPE_ID,
      "scope" => 123
    })
    assert_equal(400, r_bad_param.status)
    assert_equal("invalid_request", r_bad_param.error)
  end
end
