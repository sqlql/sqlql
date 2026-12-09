# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "stringio"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/mcp/server"
require "sqlql/adapters/mcp/stdio"

class McpServerTest < Test::Unit::TestCase
  class StubExecutor
    attr_reader :executed_sqls

    def initialize(rows: [])
      @rows = rows
      @executed_sqls = []
    end

    def execute(sql)
      @executed_sqls << sql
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
          description: "Application users",
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :name, label: :public, type: "text"),
            SQLQL::Core::ColumnSpec.new(name: :status, label: :internal, type: "text"),
            SQLQL::Core::ColumnSpec.new(name: :email, label: :pii, type: "text")
          ],
          policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
        ),
        SQLQL::Core::TableConfig.new(
          name: :secrets,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :token, label: :pii)
          ]
        )
      ],
      virtual_ctes: [
        SQLQL::Core::VirtualCTE.new(
          name: :myself,
          columns: %w[user_id],
          description: "Current authenticated actor",
          builder: ->(ctx, q) { "SELECT #{q.literal(ctx[:user_id])} AS user_id" }
        )
      ],
      label_policy: @label_policy
    )

    @cancelled = []
    @deleted = []
    @command_registry = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :cancel_order,
          description: "Cancel a pending order",
          args: [
            SQLQL::Core::ArgSpec.new(name: :order_id, type: :integer, required: true, description: "Order ID")
          ],
          allowed_roles: %w[support admin],
          handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
            @cancelled << args["order_id"]
            { "order_id" => args["order_id"], "status" => "cancelled" }
          end
        ),
        SQLQL::Core::CommandSpec.new(
          name: :delete_user,
          description: "Permanently delete a user",
          args: [
            SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer, required: true)
          ],
          allowed_roles: %w[admin],
          requires_confirmation: true,
          preview_builder: ->(args, _ctx) { { "will_delete_user_id" => args["user_id"] } },
          handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
            @deleted << args["user_id"]
            { "deleted_user_id" => args["user_id"] }
          end
        )
      ]
    )

    @executor = StubExecutor.new(rows: [{ "id" => 1, "name" => "Alice", "status" => "active" }])
    @audit_logger = MemoryAuditLogger.new
    @engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      audit_logger: @audit_logger,
      command_registry: @command_registry
    )
    @server = SQLQL::Adapters::MCP::Server.new(engine: @engine, server_name: "acme-admin-sqlql")
  end

  def test_initialize_and_notifications_and_ping
    init_res = @server.handle_request({ "jsonrpc" => "2.0", "id" => 1, "method" => "initialize", "params" => {} })
    assert_equal("2.0", init_res["jsonrpc"])
    assert_equal(1, init_res["id"])
    assert_equal("acme-admin-sqlql", init_res["result"]["serverInfo"]["name"])
    assert_equal(SQLQL::VERSION, init_res["result"]["serverInfo"]["version"])
    assert_not_nil(init_res["result"]["protocolVersion"])
    assert_equal({}, init_res["result"]["capabilities"]["tools"])

    notif_res = @server.handle_request({ "jsonrpc" => "2.0", "method" => "notifications/initialized" })
    assert_nil(notif_res)

    ping_res = @server.handle_request({ "jsonrpc" => "2.0", "id" => 2, "method" => "ping" })
    assert_equal({}, ping_res["result"])
  end

  def test_tools_list_generates_three_tools_with_required_schemas
    res = @server.handle_request(
      { "jsonrpc" => "2.0", "id" => 10, "method" => "tools/list" },
      role: "support"
    )
    tools = res["result"]["tools"]
    assert_equal(%w[describe_schema query run_command], tools.map { |t| t["name"] })

    query_tool = tools.find { |t| t["name"] == "query" }
    assert_equal(%w[sql why], query_tool["inputSchema"]["required"])

    cmd_tool = tools.find { |t| t["name"] == "run_command" }
    assert_equal(%w[name args why], cmd_tool["inputSchema"]["required"])
    assert_equal(["cancel_order"], cmd_tool["inputSchema"]["properties"]["name"]["enum"])
    assert_not_nil(cmd_tool["inputSchema"]["properties"]["confirmation_token"])

    admin_res = @server.handle_request(
      { "jsonrpc" => "2.0", "id" => 11, "method" => "tools/list" },
      role: "admin"
    )
    admin_cmd = admin_res["result"]["tools"].find { |t| t["name"] == "run_command" }
    assert_equal(%w[cancel_order delete_user], admin_cmd["inputSchema"]["properties"]["name"]["enum"])
  end

  def test_describe_schema_filters_columns_tables_and_commands_by_role
    support_res = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 20,
        "method" => "tools/call",
        "params" => { "name" => "describe_schema", "arguments" => {} }
      },
      role: "support"
    )
    assert_false(support_res["result"]["isError"])
    payload = JSON.parse(support_res["result"]["content"].first["text"])

    table_names = payload["tables"].map { |t| t["name"] }
    assert_equal(["users"], table_names) # secrets has only pii column, hidden from support
    user_cols = payload["tables"].first["columns"].map { |c| c["name"] }
    assert_equal(%w[id name status], user_cols)
    assert_not_includes(user_cols, "email")
    assert_equal(["myself"], payload["virtual_ctes"].map { |v| v["name"] })
    assert_equal(["cancel_order"], payload["commands"].map { |c| c["name"] })

    admin_res = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 21,
        "method" => "tools/call",
        "params" => { "name" => "describe_schema", "arguments" => {} }
      },
      role: "admin"
    )
    admin_payload = JSON.parse(admin_res["result"]["content"].first["text"])
    assert_equal(%w[users secrets], admin_payload["tables"].map { |t| t["name"] })
    admin_user_cols = admin_payload["tables"].first["columns"].map { |c| c["name"] }
    assert_includes(admin_user_cols, "email")
    assert_equal(%w[cancel_order delete_user], admin_payload["commands"].map { |c| c["name"] })
  end

  def test_query_tool_requires_why_and_delegates_to_engine
    missing_why = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 30,
        "method" => "tools/call",
        "params" => {
          "name" => "query",
          "arguments" => { "sql" => "SELECT id, name FROM users" }
        }
      },
      context: { tenant_id: 1 },
      role: "support",
      actor: "agent:cs-bot"
    )
    assert_true(missing_why["result"]["isError"])
    assert_match(/why is required/, missing_why["result"]["content"].first["text"])

    ok = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 31,
        "method" => "tools/call",
        "params" => {
          "name" => "query",
          "arguments" => {
            "sql" => "SELECT id, name, status FROM users",
            "why" => "Inspect customer status for ticket #99"
          }
        }
      },
      context: { tenant_id: 5 },
      role: "support",
      actor: "agent:cs-bot"
    )
    assert_false(ok["result"]["isError"])
    body = JSON.parse(ok["result"]["content"].first["text"])
    assert_equal(1, body["row_count"])
    assert_equal("Alice", body["rows"].first["name"])
    assert_equal(1, @audit_logger.events.length)
    assert_equal("Inspect customer status for ticket #99", @audit_logger.events.first.why)

    # PII query rejected with isError: true
    forbidden = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 32,
        "method" => "tools/call",
        "params" => {
          "name" => "query",
          "arguments" => { "sql" => "SELECT email FROM users", "why" => "curious" }
        }
      },
      context: { tenant_id: 5 },
      role: "support",
      actor: "agent:cs-bot"
    )
    assert_true(forbidden["result"]["isError"])
    assert_match(/403/, forbidden["result"]["content"].first["text"])
  end

  def test_run_command_tool_supports_two_step_confirmation
    step1 = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 40,
        "method" => "tools/call",
        "params" => {
          "name" => "run_command",
          "arguments" => {
            "name" => "delete_user",
            "args" => { "user_id" => 77 },
            "why" => "User requested deletion"
          }
        }
      },
      role: "admin",
      actor: "agent:admin-bot"
    )
    assert_false(step1["result"]["isError"])
    p1 = JSON.parse(step1["result"]["content"].first["text"])
    assert_true(p1["confirmation_required"])
    assert_not_nil(p1["confirmation_token"])
    assert_equal({ "will_delete_user_id" => 77 }, p1["preview"])
    assert_empty(@deleted)

    step2 = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 41,
        "method" => "tools/call",
        "params" => {
          "name" => "run_command",
          "arguments" => {
            "name" => "delete_user",
            "args" => { "user_id" => 77 },
            "why" => "User requested deletion",
            "confirmation_token" => p1["confirmation_token"]
          }
        }
      },
      role: "admin",
      actor: "agent:admin-bot"
    )
    assert_false(step2["result"]["isError"])
    p2 = JSON.parse(step2["result"]["content"].first["text"])
    assert_equal({ "deleted_user_id" => 77 }, p2["result"])
    assert_equal([77], @deleted)
    assert_equal(1, @audit_logger.events.length)
  end

  def test_json_rpc_error_handling_via_handle_json
    parse_err = JSON.parse(@server.handle_json("{not valid json"))
    assert_equal(-32700, parse_err["error"]["code"])

    unknown_method = JSON.parse(@server.handle_json(JSON.generate({ jsonrpc: "2.0", id: 9, method: "foo/bar" })))
    assert_equal(-32601, unknown_method["error"]["code"])

    unknown_tool = JSON.parse(
      @server.handle_json(
        JSON.generate({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: { name: "nonexistent_tool", arguments: {} }
        })
      )
    )
    assert_equal(-32602, unknown_tool["error"]["code"])

    # run_command requires why and enforces role authorization
    missing_why_cmd = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 11,
        "method" => "tools/call",
        "params" => {
          "name" => "run_command",
          "arguments" => { "name" => "cancel_order", "args" => { "order_id" => 1 } }
        }
      },
      role: "support"
    )
    assert_true(missing_why_cmd["result"]["isError"])
    assert_match(/why is required/, missing_why_cmd["result"]["content"].first["text"])

    forbidden_cmd = @server.handle_request(
      {
        "jsonrpc" => "2.0",
        "id" => 12,
        "method" => "tools/call",
        "params" => {
          "name" => "run_command",
          "arguments" => { "name" => "delete_user", "args" => { "user_id" => 1 }, "why" => "escalate" }
        }
      },
      role: "support"
    )
    assert_true(forbidden_cmd["result"]["isError"])
    assert_match(/403/, forbidden_cmd["result"]["content"].first["text"])
  end

  def test_stdio_transport_processes_json_rpc_lines_and_skips_notifications
    input = StringIO.new([
      JSON.generate({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      JSON.generate({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.generate({ jsonrpc: "2.0", id: 2, method: "tools/list" })
    ].join("\n") + "\n")
    output = StringIO.new

    transport = SQLQL::Adapters::MCP::StdioTransport.new(
      server: @server,
      input: input,
      output: output,
      role: "support",
      actor: "agent:local"
    )

    assert_equal(3, transport.run)
    lines = output.string.lines.map { |l| JSON.parse(l) }
    assert_equal(2, lines.length)
    assert_equal(1, lines[0]["id"])
    assert_equal(2, lines[1]["id"])
    assert_equal(%w[describe_schema query run_command], lines[1]["result"]["tools"].map { |t| t["name"] })
  end
end
