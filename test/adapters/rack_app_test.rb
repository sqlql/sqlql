# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"

class RackAppTest < Test::Unit::TestCase
  class StubExecutor
    attr_reader :executed_sqls

    def initialize(rows: [], error: nil)
      @rows = rows
      @error = error
      @executed_sqls = []
    end

    def execute(sql)
      @executed_sqls << sql
      raise @error if @error

      @rows
    end
  end

  class MemoryAuditLogger
    attr_reader :events

    def initialize
      @events = []
    end

    def record(event)
      @events << event
    end
  end

  def setup
    @parser = SQLQL::Adapters::PgQuery::Parser.new
    @label_policy = SQLQL::Core::LabelPolicy.new(
      roles: {
        support: :internal,
        admin: :pii
      }
    )
    @schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :users,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :name, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :email, label: :pii)
          ],
          policy: ->(ctx, q) { "id = #{q.literal(ctx[:user_id])}" }
        )
      ],
      label_policy: @label_policy
    )
    @audit_logger = MemoryAuditLogger.new
    @command_registry = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :delete_user,
          args: [SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer)],
          allowed_roles: %w[admin],
          requires_confirmation: true,
          handler: SQLQL::Core::RubyCommand.new { |args, _ctx| { "deleted_id" => args["user_id"] } }
        )
      ]
    )
  end

  def build_app(rows: [{ "id" => 1, "name" => "Alice" }], error: nil, require_why: true, max_response_bytes: nil, authenticator: nil)
    @executor = StubExecutor.new(rows: rows, error: error)
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      require_why: require_why,
      audit_logger: @audit_logger,
      command_registry: @command_registry
    )
    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      authenticator: authenticator,
      max_response_bytes: max_response_bytes
    )
    Rack::MockRequest.new(app)
  end

  data("POST" => "POST", "QUERY" => "QUERY")
  def test_sqlql_with_bearer_auth_and_why_header_returns_200(method)
    auth = lambda do |token|
      return nil unless token == "valid-token"

      { context: { user_id: 1 }, role: "support", actor: "human:alice" }
    end
    req = build_app(authenticator: auth)

    res = req.request(
      method,
      "/sqlql",
      "CONTENT_TYPE" => "application/json",
      "HTTP_AUTHORIZATION" => "Bearer valid-token",
      "HTTP_X_SQLQL_WHY" => "Support ticket #42",
      "HTTP_X_REQUEST_ID" => "req-http-1",
      input: JSON.generate({ sql: "SELECT id, name FROM users" })
    )

    assert_equal(200, res.status)
    assert_equal("application/json; charset=utf-8", res.headers["content-type"])
    assert_equal("req-http-1", res.headers["x-request-id"])
    assert_equal([{ "id" => 1, "name" => "Alice" }], JSON.parse(res.body))
    assert_equal(1, @audit_logger.events.length)
    assert_equal("Support ticket #42", @audit_logger.events.first.why)
    assert_equal("human:alice", @audit_logger.events.first.actor)
  end

  def test_post_sqlql_accepts_raw_sql_body
    auth = ->(_token) { { context: { user_id: 1 }, role: "support", actor: "user:1" } }
    req = build_app(authenticator: auth)

    res = req.post(
      "/sqlql",
      "CONTENT_TYPE" => "text/plain",
      "HTTP_AUTHORIZATION" => "Bearer tok",
      "HTTP_X_SQLQL_WHY" => "raw SQL check",
      input: "SELECT id, name FROM users"
    )
    assert_equal(200, res.status)
    assert_equal([{ "id" => 1, "name" => "Alice" }], JSON.parse(res.body))
  end

  def test_query_content_type_and_authentication
    req = build_app(require_why: false, authenticator: ->(_) { { context: {}, role: "support", actor: "user:1" } })
    sql = "SELECT id, name FROM users"
    options = { "HTTP_AUTHORIZATION" => "Bearer tok", input: sql }

    assert_equal(401, req.request("QUERY", "/sqlql", "CONTENT_TYPE" => "application/sql", input: sql).status)
    assert_equal(415, req.request("QUERY", "/sqlql", options.dup).status)
    assert_equal(415, req.request("QUERY", "/sqlql", options.merge("CONTENT_TYPE" => "application/xml")).status)
    assert_equal(400, req.request("QUERY", "/sqlql", options.merge("CONTENT_TYPE" => "application/json")).status)
    invalid = options.merge("CONTENT_TYPE" => "application/json", input: JSON.generate(sql: 123))
    assert_equal(400, req.request("QUERY", "/sqlql", invalid).status)
    ["Application/SQL; charset=utf-8", "text/plain"].each do |type|
      res = req.request("QUERY", "/sqlql", options.merge("CONTENT_TYPE" => type))
      assert_equal(200, res.status, res.body)
    end
  end

  def test_auth_method_route_and_status_code_contracts
    auth = ->(token) { token == "ok" ? { context: { user_id: 1 }, role: "support", actor: "user:1" } : nil }
    req = build_app(authenticator: auth)

    # 404 unknown path
    not_found = req.post("/other", input: "SELECT 1")
    assert_equal(404, not_found.status)

    # 405 advertises only the methods allowed on each endpoint
    method_not_allowed = req.get("/sqlql")
    assert_equal(405, method_not_allowed.status)
    assert_equal("QUERY, POST", method_not_allowed.headers["allow"])
    command = req.request("QUERY", "/sqlql/commands/cancel_order")
    assert_equal(405, command.status)
    assert_equal("POST", command.headers["allow"])

    # 401 missing or invalid Bearer token
    unauth_missing = req.post("/sqlql", input: "SELECT id FROM users")
    assert_equal(401, unauth_missing.status)

    unauth_bad = req.post("/sqlql", "HTTP_AUTHORIZATION" => "Bearer wrong", input: "SELECT id FROM users")
    assert_equal(401, unauth_bad.status)

    # 400 missing why
    missing_why = req.post(
      "/sqlql",
      "HTTP_AUTHORIZATION" => "Bearer ok",
      input: "SELECT id FROM users"
    )
    assert_equal(400, missing_why.status)
    assert_equal({ "error" => "why is required" }, JSON.parse(missing_why.body))

    # 400 invalid JSON
    bad_json = req.post(
      "/sqlql",
      "CONTENT_TYPE" => "application/json",
      "HTTP_AUTHORIZATION" => "Bearer ok",
      "HTTP_X_SQLQL_WHY" => "test",
      input: "{invalid"
    )
    assert_equal(400, bad_json.status)

    # 403 forbidden PII column
    forbidden = req.post(
      "/sqlql",
      "HTTP_AUTHORIZATION" => "Bearer ok",
      "HTTP_X_SQLQL_WHY" => "trying to read email",
      input: "SELECT email FROM users"
    )
    assert_equal(403, forbidden.status)
  end

  def test_max_response_bytes_guard_returns_413
    req = build_app(
      rows: [{ "id" => 1, "name" => "A" * 200 }],
      require_why: false,
      max_response_bytes: 50
    )

    res = req.post("/sqlql", input: "SELECT id, name FROM users")
    assert_equal(413, res.status)
    assert_match(/max_response_bytes=50/, JSON.parse(res.body)["error"])
  end

  def test_sanitized_500_on_execution_error
    req = build_app(
      error: SQLQL::Core::ExecutionError.new("relation internal_secret does not exist"),
      require_why: false
    )

    res = req.post("/sqlql", input: "SELECT id FROM users")
    assert_equal(500, res.status)
    assert_equal({ "error" => "query execution failed" }, JSON.parse(res.body))
  end

  def test_post_command_endpoint_supports_two_step_confirmation
    auth = ->(_token) { { context: { user_id: 1 }, role: "admin", actor: "admin:1" } }
    req = build_app(authenticator: auth, require_why: true)

    step1 = req.post(
      "/sqlql/commands/delete_user",
      "CONTENT_TYPE" => "application/json",
      "HTTP_AUTHORIZATION" => "Bearer tok",
      "HTTP_X_SQLQL_WHY" => "GDPR erase",
      input: JSON.generate({ args: { user_id: 99 } })
    )
    assert_equal(202, step1.status)
    body1 = JSON.parse(step1.body)
    assert_true(body1["confirmation_required"])
    assert_not_nil(body1["confirmation_token"])

    step2 = req.post(
      "/sqlql/commands/delete_user",
      "CONTENT_TYPE" => "application/json",
      "HTTP_AUTHORIZATION" => "Bearer tok",
      "HTTP_X_SQLQL_WHY" => "GDPR erase",
      input: JSON.generate({ args: { user_id: 99 }, confirmation_token: body1["confirmation_token"] })
    )
    assert_equal(200, step2.status)
    assert_equal({ "result" => { "deleted_id" => 99 } }, JSON.parse(step2.body))
  end

  def test_lsn_headers_propagate_between_command_and_query
    seen_min_lsns = []
    lsn_exec = Object.new
    lsn_exec.define_singleton_method(:last_write_lsn) { "0/16B3748" }
    lsn_exec.define_singleton_method(:with_min_lsn) do |lsn, &blk|
      seen_min_lsns << lsn
      blk.call
    end
    lsn_exec.define_singleton_method(:execute) { |_sql| [{ "id" => 1, "name" => "Alice" }] }

    no_confirm_reg = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :touch,
          allowed_roles: %w[admin],
          handler: SQLQL::Core::RubyCommand.new { |_a, _c| { "ok" => true } }
        )
      ]
    )
    engine = SQLQL::Core::Engine.new(schema: @schema, parser: @parser, executor: lsn_exec, command_registry: no_confirm_reg)
    app = SQLQL::Adapters::Rack::App.new(engine: engine, executor: lsn_exec, default_role: "admin")
    mock = Rack::MockRequest.new(app)

    cmd_res = mock.post("/sqlql/commands/touch", "CONTENT_TYPE" => "application/json", input: "{}")
    assert_equal(200, cmd_res.status)
    assert_equal("0/16B3748", cmd_res.headers["x-sqlql-lsn"])

    q_res = mock.post("/sqlql", "HTTP_X_SQLQL_MIN_LSN" => "0/16B3748", input: "SELECT id, name FROM users")
    assert_equal(200, q_res.status)
    assert_equal(["0/16B3748"], seen_min_lsns)
  end
end
