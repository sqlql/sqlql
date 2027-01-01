# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "securerandom"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"
require "sqlql/adapters/http_signature"

class RackAppHTTPSignatureTest < Test::Unit::TestCase
  HS = SQLQL::Adapters::HTTPSignature
  NOW = 1_800_000_000
  COMMAND_URI = "http://example.org/sqlql/commands/rename_user"
  QUERY_URI = "http://example.org/sqlql"

  class StubExecutor
    attr_reader :executed_sqls

    def initialize
      @executed_sqls = []
    end

    def execute(sql)
      @executed_sqls << sql
      [{ "id" => 1, "name" => "Alice" }]
    end
  end

  def setup
    @client_key = HS::Key.new(keyid: "client-1", pkey: OpenSSL::PKey.generate_key("ED25519"))
    @server_key = HS::Key.new(keyid: "sqlql-server", pkey: OpenSSL::PKey::EC.generate("prime256v1"))
    @client_signer = HS::Signer.new(key: @client_key, clock: -> { NOW })
    @verifier = HS::Verifier.new(key_resolver: HS::StaticKeyResolver.new([@client_key]), clock: -> { NOW })
    @handled = []
    @executor = StubExecutor.new
  end

  def build_app(**options)
    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :users,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :name, label: :public)
          ],
          policy: ->(_ctx, _q) { "true" }
        )
      ],
      label_policy: SQLQL::Core::LabelPolicy.new(roles: { admin: :public })
    )
    handled = @handled
    registry = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :rename_user,
          args: [SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer)],
          allowed_roles: %w[admin],
          handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
            handled << args
            { "renamed_id" => args["user_id"] }
          end
        )
      ]
    )
    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: @executor,
      require_why: false,
      command_registry: registry
    )
    defaults = { authenticator: ->(_token) { { context: {}, role: "admin", actor: "service:batch" } } }
    Rack::MockRequest.new(SQLQL::Adapters::Rack::App.new(engine: engine, **defaults, **options))
  end

  def signed_options(uri:, body:, content_type:, signer: @client_signer, token: "tok")
    headers = { "content-type" => content_type, "authorization" => "Bearer #{token}" }
    added = signer.sign_request(method: "POST", uri: uri, headers: headers, body: body)
    {
      "CONTENT_TYPE" => content_type,
      "HTTP_AUTHORIZATION" => "Bearer #{token}",
      "HTTP_CONTENT_DIGEST" => added["content-digest"],
      "HTTP_SIGNATURE_INPUT" => added["signature-input"],
      "HTTP_SIGNATURE" => added["signature"],
      :input => body
    }
  end

  def command_options(body: JSON.generate({ args: { user_id: 7 } }), **)
    signed_options(uri: COMMAND_URI, body: body, content_type: "application/json", **)
  end

  def query_options(**)
    signed_options(uri: QUERY_URI, body: "SELECT id, name FROM users", content_type: "application/sql", **)
  end

  def unsigned(options)
    options.reject { |key, _| %w[HTTP_SIGNATURE HTTP_SIGNATURE_INPUT HTTP_CONTENT_DIGEST].include?(key) }
  end

  def test_signed_command_is_executed
    res = build_app(signature_verifier: @verifier).post("/sqlql/commands/rename_user", command_options)

    assert_equal(200, res.status)
    assert_equal({ "result" => { "renamed_id" => 7 } }, JSON.parse(res.body))
    assert_equal([{ "user_id" => 7 }], @handled)
  end

  def test_replayed_command_is_executed_once
    signer = HS::Signer.new(key: @client_key, nonce_generator: -> { SecureRandom.uuid }, clock: -> { NOW })
    verifier = HS::Verifier.new(
      key_resolver: HS::StaticKeyResolver.new([@client_key]),
      replay_guard: HS::MemoryReplayGuard.new(clock: -> { NOW }),
      clock: -> { NOW }
    )
    app = build_app(signature_verifier: verifier)
    captured = command_options(signer: signer)

    assert_equal(200, app.post("/sqlql/commands/rename_user", captured).status)
    replay = app.post("/sqlql/commands/rename_user", captured)
    assert_equal(401, replay.status)
    assert_equal({ "error" => "invalid or missing HTTP message signature" }, JSON.parse(replay.body))
    assert_equal(1, @handled.length)

    assert_equal(200, app.post("/sqlql/commands/rename_user", command_options(signer: signer)).status)
    assert_equal(2, @handled.length)
  end

  def test_unsigned_command_is_rejected_before_authentication_and_execution
    authenticated = []
    app = build_app(
      signature_verifier: @verifier,
      authenticator: lambda do |token|
        authenticated << token
        { context: {}, role: "admin", actor: "service:batch" }
      end
    )

    res = app.post("/sqlql/commands/rename_user", unsigned(command_options))

    assert_equal(401, res.status)
    assert_equal({ "error" => "invalid or missing HTTP message signature" }, JSON.parse(res.body))
    assert_equal([], authenticated)
    assert_equal([], @handled)
  end

  def test_command_with_tampered_body_is_rejected
    options = command_options.merge(input: JSON.generate({ args: { user_id: 8 } }))

    res = build_app(signature_verifier: @verifier).post("/sqlql/commands/rename_user", options)

    assert_equal(401, res.status)
    assert_equal([], @handled)
  end

  def test_command_signed_for_another_command_is_rejected
    res = build_app(signature_verifier: @verifier).post("/sqlql/commands/delete_everything", command_options)

    assert_equal(401, res.status)
  end

  def test_command_signed_by_unknown_key_is_rejected
    stranger = HS::Signer.new(
      key: HS::Key.new(keyid: "client-1", pkey: OpenSSL::PKey.generate_key("ED25519")), clock: -> { NOW }
    )

    res = build_app(signature_verifier: @verifier).post(
      "/sqlql/commands/rename_user", command_options(signer: stranger)
    )

    assert_equal(401, res.status)
    assert_equal([], @handled)
  end

  def test_queries_do_not_require_a_signature_by_default
    res = build_app(signature_verifier: @verifier).post("/sqlql", unsigned(query_options))

    assert_equal(200, res.status)
    assert_equal([{ "id" => 1, "name" => "Alice" }], JSON.parse(res.body))
  end

  def test_presented_but_invalid_signature_is_rejected_even_when_optional
    options = query_options.merge(input: "SELECT id FROM users")

    res = build_app(signature_verifier: @verifier).post("/sqlql", options)

    assert_equal(401, res.status)
    assert_equal([], @executor.executed_sqls)
  end

  def test_signature_can_be_required_for_all_requests
    app = build_app(signature_verifier: @verifier, signature_required_for: :all)

    assert_equal(401, app.post("/sqlql", unsigned(query_options)).status)
    assert_equal(200, app.post("/sqlql", query_options).status)
  end

  def test_signature_requirement_can_be_disabled_while_still_verifying_presented_signatures
    app = build_app(signature_verifier: @verifier, signature_required_for: :none)

    assert_equal(200, app.post("/sqlql/commands/rename_user", unsigned(command_options)).status)
    assert_equal(
      401,
      app.post("/sqlql/commands/rename_user", command_options.merge(input: '{"args":{"user_id":9}}')).status
    )
  end

  def test_authenticator_can_bind_the_principal_to_the_signing_key
    bindings = { "tok" => "client-1", "other-tok" => "client-2" }
    authenticator = lambda do |token, env|
      verification = env[SQLQL::Adapters::Rack::App::SIGNATURE_ENV_KEY]
      return nil unless verification&.keyid == bindings[token]

      { context: {}, role: "admin", actor: "service:#{verification.keyid}" }
    end
    app = build_app(signature_verifier: @verifier, authenticator: authenticator)

    assert_equal(200, app.post("/sqlql/commands/rename_user", command_options).status)
    assert_equal(401, app.post("/sqlql/commands/rename_user", command_options(token: "other-tok")).status)
  end

  def test_rejects_unknown_signature_requirement
    assert_raise(ArgumentError) { build_app(signature_verifier: @verifier, signature_required_for: :sometimes) }
  end

  def test_responses_are_signed_when_a_response_signer_is_configured
    signer = HS::Signer.new(key: @server_key, tag: "sqlql", clock: -> { NOW })
    res = build_app(response_signer: signer).post(
      "/sqlql", "CONTENT_TYPE" => "application/sql", "HTTP_AUTHORIZATION" => "Bearer tok",
                input: "SELECT id, name FROM users"
    )

    assert_equal(200, res.status)
    client_verifier = HS::Verifier.new(
      key_resolver: HS::StaticKeyResolver.new([@server_key]), required_tag: "sqlql", clock: -> { NOW }
    )
    assert_true(client_verifier.verify_response(status: res.status, headers: res.headers, body: res.body).ok?)
    assert_equal(
      :content_digest_mismatch,
      client_verifier.verify_response(status: res.status, headers: res.headers, body: "[]").reason
    )
  end

  def test_error_responses_are_signed_too
    signer = HS::Signer.new(key: @server_key, clock: -> { NOW })
    res = build_app(response_signer: signer).get("/nope")

    assert_equal(404, res.status)
    client_verifier = HS::Verifier.new(key_resolver: HS::StaticKeyResolver.new([@server_key]), clock: -> { NOW })
    assert_true(client_verifier.verify_response(status: 404, headers: res.headers, body: res.body).ok?)
  end

  def test_responses_carry_no_signature_fields_by_default
    res = build_app.post(
      "/sqlql", "CONTENT_TYPE" => "application/sql", "HTTP_AUTHORIZATION" => "Bearer tok",
                input: "SELECT id, name FROM users"
    )

    assert_equal(200, res.status)
    assert_nil(res.headers["signature"])
    assert_nil(res.headers["content-digest"])
  end
end
