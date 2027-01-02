# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "uri"
require "sqlql/adapters/auth"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"

class RackAppOidcExchangeTest < Test::Unit::TestCase
  Auth = SQLQL::Adapters::Auth
  JWK = Auth::JWK

  class FakeAuditLogger
    attr_reader :events

    def initialize
      @events = []
    end

    def record(event)
      @events << event
    end
  end

  def sign_jwt(key, payload, typ: "JWT")
    header = { "alg" => key.effective_alg, "kid" => key.kid, "typ" => typ }
    signing_input = "#{Auth::Base64URL.encode(JSON.generate(header))}.#{Auth::Base64URL.encode(JSON.generate(payload))}"
    sig = key.sign(signing_input)
    "#{signing_input}.#{Auth::Base64URL.encode(sig)}"
  end

  def build_schema_and_engine(audit_logger: nil)
    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :orders,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :tenant_id, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :customer_email, label: :pii)
          ],
          policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
        )
      ],
      label_policy: SQLQL::Core::LabelPolicy.new(
        roles: {
          viewer: :public,
          support: :pii
        }
      )
    )

    executed_sqls = []
    executor = Object.new
    executor.define_singleton_method(:execute) do |sql|
      executed_sqls << sql
      [{ "id" => 1, "tenant_id" => 42 }]
    end

    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor,
      audit_logger: audit_logger
    )
    [engine, executed_sqls]
  end

  def test_oidc_endpoints_are_disabled_by_default
    engine, = build_schema_and_engine
    app = SQLQL::Adapters::Rack::App.new(engine: engine)
    mock = Rack::MockRequest.new(app)

    assert_equal(404, mock.post("/sqlql/oauth/token", "CONTENT_TYPE" => "application/x-www-form-urlencoded", input: "").status)
    assert_equal(404, mock.get("/sqlql/.well-known/jwks.json").status)
    assert_equal(404, mock.get("/sqlql/.well-known/openid-configuration").status)
  end

  def test_discovery_metadata_reflects_client_authentication_and_missing_endpoint
    engine, = build_schema_and_engine
    issuer = Auth::TokenIssuer.new(issuer: "https://api.example.com/sqlql", signing_key: JWK::Key.generate("EdDSA", kid: "k1"))
    metadata = lambda do |exchanger|
      app = SQLQL::Adapters::Rack::App.new(engine: engine, token_issuer: issuer, token_exchanger: exchanger)
      JSON.parse(Rack::MockRequest.new(app).get("/sqlql/.well-known/openid-configuration").body)
    end
    exchanger = lambda do |**options|
      Auth::TokenExchanger.new(subject_verifier: issuer, token_issuer: issuer, client_authenticator: ->(_env) { true }, **options)
    end

    assert_false(metadata.call(exchanger.call).key?("token_endpoint_auth_methods_supported"))
    named = metadata.call(exchanger.call(client_auth_methods: ["client_secret_basic"]))
    assert_equal(["client_secret_basic"], named["token_endpoint_auth_methods_supported"])

    issuer_only = metadata.call(nil)
    assert_equal([], issuer_only["grant_types_supported"])
    assert_false(issuer_only.key?("token_endpoint"))
  end

  def test_token_endpoint_requires_a_signature_only_when_everything_must_be_signed
    engine, = build_schema_and_engine
    issuer = Auth::TokenIssuer.new(issuer: "https://api.example.com/sqlql", signing_key: JWK::Key.generate("EdDSA", kid: "k1"))
    exchanger = Auth::TokenExchanger.new(subject_verifier: issuer, token_issuer: issuer)
    rejecting = Object.new
    rejecting.define_singleton_method(:verify_request) { |_env| Struct.new(:ok?).new(false) }
    status = lambda do |required_for, headers = {}|
      app = SQLQL::Adapters::Rack::App.new(
        engine: engine, token_exchanger: exchanger, signature_verifier: rejecting, signature_required_for: required_for
      )
      form = { "CONTENT_TYPE" => "application/x-www-form-urlencoded", input: "grant_type=x" }
      Rack::MockRequest.new(app).post("/sqlql/oauth/token", form.merge(headers)).status
    end

    assert_equal(400, status.call(:commands))
    assert_equal(401, status.call(:all))
    assert_equal(401, status.call(:commands, { "HTTP_SIGNATURE" => "sig1=:AA==:" }))
  end

  def test_rack_app_discovery_jwks_token_exchange_and_query_end_to_end
    now = 1_700_000_000
    idp_key = JWK::Key.generate("ES256", kid: "idp-k1")
    sqlql_key = JWK::Key.generate("EdDSA", kid: "sqlql-k1")
    audit_logger = FakeAuditLogger.new
    engine, executed_sqls = build_schema_and_engine(audit_logger: audit_logger)

    trust_policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://api.example.com/sqlql",
          match: { "kind" => "user" },
          role: "viewer",
          actor_claim: "sub",
          context_claims: { tenant_id: "tenant_id" },
          auth_method: :oidc
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://idp.example.com",
          audience: "https://api.example.com/sqlql",
          match: { "kind" => "service" },
          role: "delegate",
          actor_claim: "sub",
          auth_method: :wif
        )
      ]
    )

    oidc_verifier = Auth::OIDCVerifier.new(
      trust_policy: trust_policy,
      issuers: { "https://idp.example.com" => { jwks: { "keys" => [idp_key.to_public_jwk] } } },
      clock: -> { now }
    )

    token_issuer = Auth::TokenIssuer.new(
      issuer: "https://api.example.com/sqlql",
      audience: "https://api.example.com/sqlql",
      signing_key: sqlql_key,
      default_ttl_seconds: 300,
      clock: -> { now }
    )

    exchanger = Auth::TokenExchanger.new(
      subject_verifier: Auth::CompositeAuthenticator.new([token_issuer, oidc_verifier]),
      actor_verifier: oidc_verifier,
      token_issuer: token_issuer,
      allow_delegation: true,
      allowed_actor_roles: ["delegate"],
      allowed_audiences: ["https://api.example.com/sqlql"]
    )

    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      path: "/sqlql",
      authenticator: token_issuer,
      token_exchanger: exchanger,
      token_issuer: token_issuer
    )
    mock = Rack::MockRequest.new(app)

    # 1. Discovery & JWKS publication
    disc_res = mock.get("/sqlql/.well-known/openid-configuration")
    assert_equal(200, disc_res.status)
    assert_equal("public, max-age=300", disc_res.headers["cache-control"])
    disc = JSON.parse(disc_res.body)
    assert_equal("https://api.example.com/sqlql", disc["issuer"])
    assert_equal("https://api.example.com/sqlql/.well-known/jwks.json", disc["jwks_uri"])
    assert_equal("https://api.example.com/sqlql/oauth/token", disc["token_endpoint"])
    assert_equal([Auth::TokenExchanger::GRANT_TYPE], disc["grant_types_supported"])
    assert_equal(["none"], disc["token_endpoint_auth_methods_supported"])
    assert_equal([], disc["response_types_supported"])
    assert_equal(["public"], disc["subject_types_supported"])

    jwks_res = mock.get("/sqlql/.well-known/jwks.json")
    assert_equal(200, jwks_res.status)
    jwks = JSON.parse(jwks_res.body)
    assert_equal(1, jwks["keys"].length)
    assert_equal("sqlql-k1", jwks["keys"].first["kid"])
    assert_equal("Ed25519", jwks["keys"].first["crv"])

    # Method enforcement
    assert_equal(405, mock.post("/sqlql/.well-known/jwks.json").status)
    assert_equal(405, mock.get("/sqlql/oauth/token").status)

    # Content-Type & duplicate parameter guards on /oauth/token
    bad_ct = mock.post("/sqlql/oauth/token", "CONTENT_TYPE" => "application/json", input: "{}")
    assert_equal(400, bad_ct.status)
    assert_equal("no-store", bad_ct.headers["cache-control"])
    assert_equal("invalid_request", JSON.parse(bad_ct.body)["error"])

    dup_param = mock.post(
      "/sqlql/oauth/token",
      "CONTENT_TYPE" => "application/x-www-form-urlencoded",
      input: "grant_type=a&grant_type=b"
    )
    assert_equal(400, dup_param.status)
    assert_equal("invalid_request", JSON.parse(dup_param.body)["error"])

    # 2. Client exchanges external IdP token using TokenExchangeClient -> Rack::App
    user_id_token = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://api.example.com/sqlql",
      "sub" => "user:alice",
      "kind" => "user",
      "tenant_id" => 42,
      "iat" => now,
      "exp" => now + 600
    })
    svc_token = sign_jwt(idp_key, {
      "iss" => "https://idp.example.com",
      "aud" => "https://api.example.com/sqlql",
      "sub" => "svc:analytics-gateway",
      "kind" => "service",
      "iat" => now,
      "exp" => now + 600
    })

    rack_poster = lambda do |url, body, headers|
      path = URI.parse(url).path
      res = mock.post(path, "CONTENT_TYPE" => headers["Content-Type"], input: body)
      assert_equal("no-store", res.headers["cache-control"])
      assert_equal("no-cache", res.headers["pragma"])
      [res.status, res.body]
    end

    client = Auth::TokenExchangeClient.new(
      token_endpoint: disc["token_endpoint"],
      http_poster: rack_poster,
      clock: -> { now }
    )

    exchanged = client.exchange_once(
      subject_token: user_id_token,
      subject_token_type: Auth::TokenExchanger::TOKEN_TYPE_ID,
      actor_token: svc_token,
      actor_token_type: Auth::TokenExchanger::TOKEN_TYPE_ACCESS,
      audience: "https://api.example.com/sqlql"
    )
    sqlql_jwt = exchanged["access_token"]

    # 3. Downstream service can also verify sqlql_jwt via OIDC Discovery against Rack::App
    downstream_store = Auth::JWKSStore.new(
      issuer: "https://api.example.com/sqlql",
      discover: true,
      http_getter: ->(url) { mock.get(URI.parse(url).path).body }
    )
    downstream_verifier = Auth::OIDCVerifier.new(jwks_store: downstream_store, clock: -> { now })
    downstream_claims = downstream_verifier.verify_claims(sqlql_jwt)
    assert_not_nil(downstream_claims)
    assert_equal("user:alice", downstream_claims.subject)
    assert_equal({ "sub" => "svc:analytics-gateway" }, downstream_claims.claim("act"))

    # 4. Execute SQLQL QUERY with exchanged token -> tenant policy, label auth & audit acting_for
    q_ok = mock.request(
      "QUERY",
      "/sqlql",
      "CONTENT_TYPE" => "application/sql",
      "HTTP_AUTHORIZATION" => "Bearer #{sqlql_jwt}",
      "HTTP_X_SQLQL_WHY" => "dashboard refresh",
      input: "SELECT id, tenant_id FROM orders"
    )
    assert_equal(200, q_ok.status)
    assert_match(/tenant_id = 42/, executed_sqls.last)
    assert_equal(1, audit_logger.events.length)
    assert_equal("svc:analytics-gateway", audit_logger.events.last.actor)
    assert_equal("user:alice", audit_logger.events.last.acting_for)
    assert_equal("dashboard refresh", audit_logger.events.last.why)

    # Viewer role is still blocked from PII column even via delegated service token
    q_pii = mock.request(
      "QUERY",
      "/sqlql",
      "CONTENT_TYPE" => "application/sql",
      "HTTP_AUTHORIZATION" => "Bearer #{sqlql_jwt}",
      input: "SELECT customer_email FROM orders"
    )
    assert_equal(403, q_pii.status)
  end
end
