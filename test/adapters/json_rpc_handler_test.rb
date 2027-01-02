# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/json_rpc"

class JSONRPCHandlerTest < Test::Unit::TestCase
  class StubExecutor
    attr_reader :executed_sqls, :min_lsns
    attr_accessor :last_write_lsn

    def initialize(rows: [], error: nil)
      @rows = rows
      @error = error
      @executed_sqls = []
      @min_lsns = []
    end

    def execute(sql)
      @executed_sqls << sql
      raise @error if @error

      @rows
    end

    def with_min_lsn(lsn)
      @min_lsns << lsn
      yield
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

  AUTH = { context: { user_id: 1 }, role: "admin", actor: "human:alice", acting_for: nil }.freeze

  def setup
    @audit_logger = MemoryAuditLogger.new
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
      label_policy: SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
    )
    @calls = []
    calls = @calls
    @command_registry = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :rename_user,
          args: [
            SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer),
            SQLQL::Core::ArgSpec.new(name: :name, type: :string)
          ],
          allowed_roles: %w[admin],
          handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
            calls << args
            { "renamed_id" => args["user_id"] }
          end
        ),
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

  def build_handler(rows: [{ "id" => 1, "name" => "Alice" }], error: nil, require_why: false, **options)
    @executor = StubExecutor.new(rows: rows, error: error)
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: @executor,
      require_why: require_why,
      audit_logger: @audit_logger,
      command_registry: @command_registry
    )
    dispatcher = SQLQL::Adapters::Invocation::Dispatcher.new(engine: engine, executor: @executor)
    SQLQL::Adapters::JSONRPC::Handler.new(dispatcher: dispatcher, **options)
  end

  def rpc(handler, message, auth: AUTH, request_id: "req-1", default_why: nil)
    raw = message.is_a?(String) ? message : JSON.generate(message)
    handler.handle(raw, auth: auth, request_id: request_id, default_why: default_why)
  end

  def call(method, params, id: 1)
    { "jsonrpc" => "2.0", "id" => id, "method" => method, "params" => params }
  end

  # --- sqlql.query -----------------------------------------------------

  def test_query_returns_rows
    res = rpc(build_handler, call("sqlql.query", { "sql" => "SELECT id, name FROM users", "why" => "ticket 42" }))

    assert_equal({ "jsonrpc" => "2.0", "id" => 1, "result" => { "rows" => [{ "id" => 1, "name" => "Alice" }] } }, res)
    event = @audit_logger.events.first
    assert_equal("ticket 42", event.why)
    assert_equal("human:alice", event.actor)
    assert_equal("req-1", event.request_id)
  end

  def test_query_applies_role_and_context_from_auth
    handler = build_handler
    auth = { context: { user_id: 7 }, role: "support", actor: "user:7", acting_for: nil }

    denied = rpc(handler, call("sqlql.query", { "sql" => "SELECT email FROM users" }), auth: auth)
    assert_equal(-32003, denied["error"]["code"])
    assert_equal(403, denied["error"]["data"]["status"])

    rpc(handler, call("sqlql.query", { "sql" => "SELECT id FROM users" }), auth: auth)
    assert_match(/id = 7/, @executor.executed_sqls.last)
  end

  def test_query_falls_back_to_the_transport_level_why
    handler = build_handler(require_why: true)

    missing = rpc(handler, call("sqlql.query", { "sql" => "SELECT id FROM users" }))
    assert_equal(-32602, missing["error"]["code"])
    assert_equal("why is required", missing["error"]["message"])

    rpc(handler, call("sqlql.query", { "sql" => "SELECT id FROM users" }), default_why: "from header")
    rpc(handler, call("sqlql.query", { "sql" => "SELECT id FROM users", "why" => "per call" }), default_why: "from header")
    assert_equal(["from header", "per call"], @audit_logger.events.map(&:why))
  end

  def test_query_passes_min_lsn_to_the_executor
    handler = build_handler
    rpc(handler, call("sqlql.query", { "sql" => "SELECT id FROM users", "min_lsn" => "0/16B3748" }))

    assert_equal(["0/16B3748"], @executor.min_lsns)
  end

  def test_query_rejects_malformed_params
    handler = build_handler
    [
      nil,
      ["SELECT 1"],
      {},
      { "sql" => 123 },
      { "sql" => "SELECT id FROM users", "why" => 1 },
      { "sql" => "SELECT id FROM users", "min_lsn" => 1 },
      { "sql" => "SELECT id FROM users", "unknown" => true }
    ].each do |params|
      res = rpc(handler, call("sqlql.query", params))
      assert_equal(-32602, res["error"]["code"], params.inspect)
    end
    assert_empty(@executor.executed_sqls)
  end

  def test_live_query_is_refused
    res = rpc(build_handler, call("sqlql.query", { "sql" => "SELECT id FROM users EMIT CHANGES" }))

    assert_equal(-32000, res["error"]["code"])
    assert_equal(501, res["error"]["data"]["status"])
    assert_match(/EMIT CHANGES/, res["error"]["message"])
    assert_empty(@executor.executed_sqls)
  end

  def test_execution_failure_is_sanitized
    handler = build_handler(error: SQLQL::Core::ExecutionError.new("relation \"secret\" does not exist"))
    res = rpc(handler, call("sqlql.query", { "sql" => "SELECT id FROM users" }))

    assert_equal(-32000, res["error"]["code"])
    assert_equal("query execution failed", res["error"]["message"])
    assert_equal({ "status" => 500, "request_id" => "req-1" }, res["error"]["data"])
  end

  def test_oversized_result_is_refused
    handler = build_handler(max_result_bytes: 20)
    res = rpc(handler, call("sqlql.query", { "sql" => "SELECT id, name FROM users" }))

    assert_equal(-32013, res["error"]["code"])
    assert_equal(413, res["error"]["data"]["status"])
  end

  # --- sqlql.command ---------------------------------------------------

  def test_command_returns_result_and_lsn
    handler = build_handler
    @executor.last_write_lsn = "0/2A"
    params = { "name" => "rename_user", "args" => { "user_id" => 1, "name" => "Bob" }, "why" => "typo" }
    res = rpc(handler, call("sqlql.command", params, id: "c-1"))

    assert_equal({ "jsonrpc" => "2.0", "id" => "c-1", "result" => { "result" => { "renamed_id" => 1 }, "lsn" => "0/2A" } }, res)
    assert_equal([{ "user_id" => 1, "name" => "Bob" }], @calls)
    assert_equal("typo", @audit_logger.events.first.why)
  end

  def test_command_without_lsn_omits_the_member
    res = rpc(build_handler, call("sqlql.command", { "name" => "rename_user", "args" => { "user_id" => 1, "name" => "Bob" } }))

    assert_equal({ "result" => { "renamed_id" => 1 } }, res["result"])
  end

  def test_command_two_step_confirmation
    handler = build_handler
    params = { "name" => "delete_user", "args" => { "user_id" => 5 } }

    first = rpc(handler, call("sqlql.command", params))
    assert_true(first["result"]["confirmation_required"])
    token = first["result"]["confirmation_token"]
    assert_kind_of(String, token)
    assert_true(first["result"].key?("preview"))

    second = rpc(handler, call("sqlql.command", params.merge("confirmation_token" => token)))
    assert_equal({ "result" => { "deleted_id" => 5 } }, second["result"])

    replay = rpc(handler, call("sqlql.command", params.merge("confirmation_token" => token)))
    assert_equal(-32602, replay["error"]["code"])
  end

  def test_command_errors_map_to_json_rpc_codes
    handler = build_handler
    support = { context: {}, role: "support", actor: "user:2", acting_for: nil }

    unknown = rpc(handler, call("sqlql.command", { "name" => "nope", "args" => {} }))
    assert_equal([-32004, 404], [unknown["error"]["code"], unknown["error"]["data"]["status"]])

    forbidden = rpc(handler, call("sqlql.command", { "name" => "rename_user", "args" => { "user_id" => 1, "name" => "x" } }), auth: support)
    assert_equal([-32003, 403], [forbidden["error"]["code"], forbidden["error"]["data"]["status"]])

    bad_args = rpc(handler, call("sqlql.command", { "name" => "rename_user", "args" => { "user_id" => "x" } }))
    assert_equal([-32602, 400], [bad_args["error"]["code"], bad_args["error"]["data"]["status"]])
    assert_empty(@calls)
  end

  def test_command_rejects_malformed_params
    handler = build_handler
    [
      nil,
      [],
      {},
      { "name" => 1 },
      { "name" => "rename_user", "args" => [1, "Bob"] },
      { "name" => "rename_user", "args" => {}, "confirmation_token" => 1 },
      { "name" => "rename_user", "args" => {}, "extra" => 1 }
    ].each do |params|
      res = rpc(handler, call("sqlql.command", params))
      assert_equal(-32602, res["error"]["code"], params.inspect)
    end
    assert_empty(@calls)
  end

  # --- JSON-RPC 2.0 envelope --------------------------------------------

  def test_parse_error
    res = rpc(build_handler, "{not json")

    assert_equal({ "jsonrpc" => "2.0", "id" => nil, "error" => { "code" => -32700, "message" => "Parse error" } }, res)
  end

  def test_invalid_requests
    handler = build_handler
    [
      "1",
      "null",
      JSON.generate({ "id" => 1, "method" => "sqlql.query" }),
      JSON.generate({ "jsonrpc" => "1.0", "id" => 1, "method" => "sqlql.query" }),
      JSON.generate({ "jsonrpc" => "2.0", "id" => 1, "method" => 5 }),
      JSON.generate({ "jsonrpc" => "2.0", "id" => { "a" => 1 }, "method" => "sqlql.query" }),
      JSON.generate({ "jsonrpc" => "2.0", "id" => true, "method" => "sqlql.query" }),
      "[]"
    ].each do |raw|
      res = rpc(handler, raw)
      assert_equal(-32600, res["error"]["code"], raw)
    end
  end

  def test_invalid_request_echoes_a_usable_id
    res = rpc(build_handler, { "jsonrpc" => "2.0", "id" => 9 })

    assert_equal(9, res["id"])
    assert_equal(-32600, res["error"]["code"])
  end

  def test_unknown_method
    res = rpc(build_handler, call("sqlql.drop_everything", {}))

    assert_equal(-32601, res["error"]["code"])
  end

  def test_null_id_is_a_request_not_a_notification
    res = rpc(build_handler, call("sqlql.query", { "sql" => "SELECT id FROM users" }, id: nil))

    assert_nil(res["id"])
    assert_true(res.key?("result"))
  end

  def test_notifications_are_not_executed
    handler = build_handler
    message = { "jsonrpc" => "2.0", "method" => "sqlql.command", "params" => { "name" => "rename_user", "args" => { "user_id" => 1, "name" => "Bob" } } }

    assert_nil(rpc(handler, message))
    assert_empty(@calls)
    assert_empty(@audit_logger.events)
  end

  # --- batch -----------------------------------------------------------

  def test_batch_runs_in_order_with_distinct_request_ids
    handler = build_handler
    batch = [
      call("sqlql.query", { "sql" => "SELECT id FROM users" }, id: "a"),
      { "jsonrpc" => "2.0", "method" => "sqlql.query", "params" => { "sql" => "SELECT id FROM users" } },
      call("sqlql.command", { "name" => "nope", "args" => {} }, id: "b"),
      5,
      call("sqlql.command", { "name" => "rename_user", "args" => { "user_id" => 1, "name" => "Bob" } }, id: "c")
    ]
    res = rpc(handler, batch, request_id: "req-9")

    assert_equal(["a", "b", nil, "c"], res.map { |r| r["id"] })
    assert_true(res[0].key?("result"))
    assert_equal(-32004, res[1]["error"]["code"])
    assert_equal(-32600, res[2]["error"]["code"])
    assert_equal({ "result" => { "renamed_id" => 1 } }, res[3]["result"])
    assert_equal(%w[req-9-0 req-9-4], @audit_logger.events.map(&:request_id))
    assert_equal("req-9-2", res[1]["error"]["data"]["request_id"])
  end

  class ExplodingDispatcher
    def query(sql:, auth:, request_id:, why: nil, min_lsn: nil)
      raise "boom: secret detail" if sql.include?("boom")

      SQLQL::Adapters::Invocation::Outcome.new(kind: :ok, status: 200, rows: [])
    end
  end

  def test_unexpected_failure_does_not_take_the_rest_of_a_batch_down
    reported = []
    handler = SQLQL::Adapters::JSONRPC::Handler.new(dispatcher: ExplodingDispatcher.new)
    batch = [
      call("sqlql.query", { "sql" => "SELECT 1" }, id: 1),
      call("sqlql.query", { "sql" => "boom" }, id: 2),
      call("sqlql.query", { "sql" => "SELECT 2" }, id: 3)
    ]
    res = handler.handle(
      JSON.generate(batch),
      auth: AUTH,
      request_id: "req-5",
      on_internal_error: ->(error, request_id) { reported << [error.message, request_id] }
    )

    assert_equal([{ "rows" => [] }, nil, { "rows" => [] }], res.map { |r| r["result"] })
    assert_equal(
      { "code" => -32603, "message" => "Internal error", "data" => { "status" => 500, "request_id" => "req-5-1" } },
      res[1]["error"]
    )
    assert_equal([["boom: secret detail", "req-5-1"]], reported)
  end

  def test_batch_of_only_notifications_returns_nothing
    handler = build_handler
    batch = [{ "jsonrpc" => "2.0", "method" => "sqlql.query", "params" => { "sql" => "SELECT id FROM users" } }]

    assert_nil(rpc(handler, batch))
    assert_empty(@executor.executed_sqls)
  end

  def test_batch_over_the_limit_is_refused_as_a_whole
    handler = build_handler(max_batch_size: 2)
    batch = Array.new(3) { |i| call("sqlql.query", { "sql" => "SELECT id FROM users" }, id: i) }
    res = rpc(handler, batch)

    assert_kind_of(Hash, res)
    assert_equal(-32600, res["error"]["code"])
    assert_match(/batch/, res["error"]["message"])
    assert_empty(@executor.executed_sqls)
  end

  def test_batch_can_be_disabled
    handler = build_handler(max_batch_size: 0)
    res = rpc(handler, [call("sqlql.query", { "sql" => "SELECT id FROM users" })])

    assert_equal(-32600, res["error"]["code"])
    assert_empty(@executor.executed_sqls)
  end
end
