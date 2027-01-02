# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "stringio"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"

class RackAppJSONRPCTest < Test::Unit::TestCase
  class StubExecutor
    attr_reader :executed_sqls

    def initialize(rows)
      @rows = rows
      @executed_sqls = []
    end

    def execute(sql)
      @executed_sqls << sql
      raise "connection reset by secret-host" if sql.include?("boom")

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

  AUTHENTICATOR = lambda do |token|
    return nil unless token == "valid-token"

    { context: { user_id: 1 }, role: "admin", actor: "human:alice" }
  end

  HEADERS = {
    "CONTENT_TYPE" => "application/json",
    "HTTP_AUTHORIZATION" => "Bearer valid-token",
    "HTTP_X_REQUEST_ID" => "req-http-1"
  }.freeze

  def build_app(**options)
    @executor = StubExecutor.new([{ "id" => 1, "name" => "Alice" }])
    @audit_logger = MemoryAuditLogger.new
    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :users,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :name, label: :public)
          ]
        )
      ],
      label_policy: SQLQL::Core::LabelPolicy.new(roles: { admin: :pii })
    )
    registry = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :rename_user,
          args: [SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer)],
          allowed_roles: %w[admin],
          handler: SQLQL::Core::RubyCommand.new { |args, _ctx| { "renamed_id" => args["user_id"] } }
        )
      ]
    )
    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: @executor,
      audit_logger: @audit_logger,
      command_registry: registry
    )
    options = { json_rpc: true, authenticator: AUTHENTICATOR }.merge(options)
    Rack::MockRequest.new(SQLQL::Adapters::Rack::App.new(engine: engine, **options))
  end

  def query_call(id: 1)
    { "jsonrpc" => "2.0", "id" => id, "method" => "sqlql.query", "params" => { "sql" => "SELECT id, name FROM users" } }
  end

  def post_rpc(req, message, headers = {}, rpc_path = "/sqlql/rpc")
    body = message.is_a?(String) ? message : JSON.generate(message)
    req.post(rpc_path, HEADERS.merge(headers).merge(input: body))
  end

  def test_endpoint_is_absent_unless_enabled
    res = post_rpc(build_app(json_rpc: false), query_call)

    assert_equal(404, res.status)
    assert_empty(@executor.executed_sqls)
  end

  def rename_call(id_literal)
    %({"jsonrpc":"2.0","id":#{id_literal},"method":"sqlql.command","params":{"name":"rename_user","args":{"user_id":7}}})
  end

  def test_id_that_cannot_be_echoed_is_refused_without_hiding_other_results
    res = post_rpc(build_app, "[#{rename_call('1')},#{rename_call('1e400')}]")

    assert_equal(200, res.status)
    first, second = JSON.parse(res.body)
    assert_equal({ "result" => { "renamed_id" => 7 } }, first["result"])
    assert_equal([nil, -32600], [second["id"], second["error"]["code"]])
    assert_equal(1, @audit_logger.events.length, "the refused call must not run")
  end

  def test_lone_surrogate_id_never_runs_the_command
    # Depending on its version, the json gem refuses this or yields invalid UTF-8.
    res = post_rpc(build_app, rename_call('"\\ud800"'))

    assert_equal(200, res.status)
    assert_include([-32700, -32600], JSON.parse(res.body)["error"]["code"])
    assert_empty(@audit_logger.events)
  end

  def test_body_that_is_not_utf8_is_a_parse_error
    res = post_rpc(build_app, rename_call("\"\xFF\""))

    assert_equal(200, res.status)
    assert_equal(-32700, JSON.parse(res.body)["error"]["code"])
    assert_empty(@audit_logger.events)
  end

  def test_unrepresentable_result_does_not_hide_other_results
    app = build_app
    rows = @executor.instance_variable_get(:@rows)
    rows[0] = { "id" => Float::NAN, "name" => "Alice" }
    res = post_rpc(app, "[#{rename_call('1')},#{JSON.generate(query_call(id: 2))}]")

    first, second = JSON.parse(res.body)
    assert_equal({ "result" => { "renamed_id" => 7 } }, first["result"])
    assert_equal([2, -32603], [second["id"], second["error"]["code"]])
  end

  def test_query_call_over_http
    res = post_rpc(build_app, query_call, "HTTP_X_SQLQL_WHY" => "ticket 42")

    assert_equal(200, res.status)
    assert_equal("application/json; charset=utf-8", res.headers["content-type"])
    assert_equal("req-http-1", res.headers["x-request-id"])
    assert_equal(
      { "jsonrpc" => "2.0", "id" => 1, "result" => { "rows" => [{ "id" => 1, "name" => "Alice" }] } },
      JSON.parse(res.body)
    )
    assert_equal(["ticket 42", "human:alice", "req-http-1"], @audit_logger.events.first.then { |e| [e.why, e.actor, e.request_id] })
  end

  def test_command_call_over_http
    message = { "jsonrpc" => "2.0", "id" => 2, "method" => "sqlql.command", "params" => { "name" => "rename_user", "args" => { "user_id" => 3 } } }
    res = post_rpc(build_app, message)

    assert_equal(200, res.status)
    assert_equal({ "result" => { "renamed_id" => 3 } }, JSON.parse(res.body)["result"])
  end

  def test_rpc_errors_use_http_200
    res = post_rpc(build_app, { "jsonrpc" => "2.0", "id" => 1, "method" => "nope" })

    assert_equal(200, res.status)
    assert_equal(-32601, JSON.parse(res.body)["error"]["code"])

    res = post_rpc(build_app, "{oops")
    assert_equal(200, res.status)
    assert_equal(-32700, JSON.parse(res.body)["error"]["code"])
  end

  def test_batch_over_http
    res = post_rpc(build_app, [query_call(id: "a"), query_call(id: "b")])

    assert_equal(200, res.status)
    assert_equal(%w[a b], JSON.parse(res.body).map { |r| r["id"] })
  end

  def test_notification_returns_204_without_executing
    res = post_rpc(build_app, query_call.reject { |k, _| k == "id" })

    assert_equal(204, res.status)
    assert_equal("", res.body)
    assert_equal("req-http-1", res.headers["x-request-id"])
    assert_nil(res.headers["content-type"])
    assert_empty(@executor.executed_sqls)
  end

  def test_authentication_is_a_transport_error
    req = build_app

    missing = post_rpc(req, query_call, "HTTP_AUTHORIZATION" => nil)
    assert_equal(401, missing.status)
    assert_equal({ "error" => "unauthorized" }, JSON.parse(missing.body))

    wrong = post_rpc(req, query_call, "HTTP_AUTHORIZATION" => "Bearer nope")
    assert_equal(401, wrong.status)
    assert_empty(@executor.executed_sqls)
  end

  def test_method_content_type_and_origin_checks
    req = build_app(allowed_origins: ["https://app.example"])

    get = req.get("/sqlql/rpc", HEADERS)
    assert_equal(405, get.status)
    assert_equal("POST", get.headers["allow"])

    assert_equal(415, post_rpc(req, query_call, "CONTENT_TYPE" => "text/plain").status)
    assert_equal(415, post_rpc(req, query_call, "CONTENT_TYPE" => nil).status)
    assert_equal(200, post_rpc(req, query_call, "CONTENT_TYPE" => "Application/JSON; charset=utf-8").status)
    assert_equal(403, post_rpc(req, query_call, "HTTP_ORIGIN" => "https://evil.example").status)
  end

  def test_unexpected_failure_is_logged_but_not_disclosed
    errors = StringIO.new
    message = query_call.merge("params" => { "sql" => "SELECT id AS boom FROM users" })
    res = post_rpc(build_app, message, "rack.errors" => errors)

    assert_equal(200, res.status)
    assert_equal(
      { "code" => -32603, "message" => "Internal error", "data" => { "status" => 500, "request_id" => "req-http-1" } },
      JSON.parse(res.body)["error"]
    )
    assert_match(/request_id=req-http-1.*secret-host/, errors.string)
  end

  def test_limits_are_passed_to_the_handler
    req = build_app(json_rpc_max_batch_size: 1, max_response_bytes: 10)

    batch = post_rpc(req, [query_call(id: 1), query_call(id: 2)])
    assert_equal(-32600, JSON.parse(batch.body)["error"]["code"])

    big = post_rpc(req, query_call)
    assert_equal(-32013, JSON.parse(big.body)["error"]["code"])
  end

  def test_custom_mount_path
    req = build_app(path: "/")

    assert_equal(200, post_rpc(req, query_call, {}, "/rpc").status)
  end

  def test_existing_endpoints_are_unchanged_when_enabled
    req = build_app

    res = req.post("/sqlql", HEADERS.merge(input: JSON.generate({ sql: "SELECT id, name FROM users" })))
    assert_equal([{ "id" => 1, "name" => "Alice" }], JSON.parse(res.body))

    res = req.post("/sqlql/commands/rename_user", HEADERS.merge(input: JSON.generate({ args: { user_id: 3 } })))
    assert_equal({ "result" => { "renamed_id" => 3 } }, JSON.parse(res.body))
  end
end
