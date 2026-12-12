# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/auth/oidc"
require "sqlql/adapters/rails/engine"

class RailsAdapterTest < Test::Unit::TestCase
  FakeColumn = Data.define(:name, :sql_type)

  class FakeUserModel
    def self.table_name
      "users"
    end

    def self.columns_hash
      {
        "id" => FakeColumn.new(name: "id", sql_type: "bigint"),
        "name" => FakeColumn.new(name: "name", sql_type: "text"),
        "email" => FakeColumn.new(name: "email", sql_type: "text"),
        "password_digest" => FakeColumn.new(name: "password_digest", sql_type: "text")
      }
    end
  end

  FakeUser = Data.define(:id, :role, :tenant_id)

  def test_schema_importer_excludes_credentials_and_auto_labels_pii
    label_policy = SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
    schema = SQLQL::Adapters::Rails::SchemaImporter.import(
      models: [FakeUserModel],
      label_policy: label_policy,
      overrides: {
        users: {
          policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
        }
      }
    )

    users = schema.fetch_table("users")
    assert_not_nil(users)
    assert_not_includes(users.column_names, "password_digest")
    assert_equal(:public, users.column_label("id"))
    assert_equal(:public, users.column_label("name"))
    assert_equal(:pii, users.column_label("email"))
    assert_equal(%w[id name], users.visible_columns(role: "support", label_policy: label_policy).map { |c| c.name })
    assert_equal(%w[id name email], users.visible_columns(role: "admin", label_policy: label_policy).map { |c| c.name })
  end

  def test_rails_mount_bridges_current_user_and_exposes_query_command_and_mcp
    label_policy = SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
    schema = SQLQL::Adapters::Rails::SchemaImporter.import(models: [FakeUserModel], label_policy: label_policy)

    executor = Object.new
    def executor.execute(_sql)
      [{ "id" => 1, "name" => "Alice" }]
    end

    cancelled = []
    registry = SQLQL::Core::CommandRegistry.new(
      commands: [
        SQLQL::Core::CommandSpec.new(
          name: :cancel_order,
          args: [SQLQL::Core::ArgSpec.new(name: :order_id, type: :integer)],
          allowed_roles: %w[support admin],
          handler: SQLQL::Core::RubyCommand.new do |args, ctx|
            cancelled << [args["order_id"], ctx[:user_id]]
            { "cancelled" => args["order_id"] }
          end
        )
      ]
    )

    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor,
      command_registry: registry
    )

    bridge = SQLQL::Adapters::Rails::CurrentUserBridge.new(
      user_resolver: ->(env) { env["fake.current_user"] },
      principal_builder: lambda do |user|
        SQLQL::Core::Principal.new(
          actor: "user:#{user.id}",
          role: user.role,
          context: { user_id: user.id, tenant_id: user.tenant_id },
          auth_method: :rails
        )
      end
    )

    mcp_auth = SQLQL::Adapters::Auth::BearerTokenAuthenticator.new
    mcp_auth.register(
      token_id: "agent-1",
      raw_token: "mcp-secret",
      principal: SQLQL::Core::Principal.new(actor: "agent:cs-bot", role: "support", context: { user_id: 99 }, auth_method: :bearer_token)
    )

    mount = SQLQL::Adapters::Rails::Mount.new(
      engine: engine,
      current_user_bridge: bridge,
      mcp_authenticator: mcp_auth
    )
    mock = Rack::MockRequest.new(mount)

    # Human Rails session query via Warden/current_user
    human_user = FakeUser.new(id: 7, role: "support", tenant_id: 1)
    q_res = mock.post("/", "fake.current_user" => human_user, input: "SELECT id, name FROM users")
    assert_equal(200, q_res.status)
    assert_equal([{ "id" => 1, "name" => "Alice" }], JSON.parse(q_res.body))

    query = mock.request("QUERY", "/", "fake.current_user" => human_user, "CONTENT_TYPE" => "application/sql", input: "SELECT id, name FROM users")
    assert_equal(200, query.status)
    assert_equal(q_res.body, query.body)
    assert_equal(405, mock.request("QUERY", "/mcp").status)

    # Human Rails session RubyCommand
    cmd_res = mock.post(
      "/commands/cancel_order",
      "CONTENT_TYPE" => "application/json",
      "fake.current_user" => human_user,
      input: JSON.generate({ args: { order_id: 55 } })
    )
    assert_equal(200, cmd_res.status)
    assert_equal([[55, 7]], cancelled)

    # Unauthenticated MCP rejected with 401
    mcp_unauth = mock.post("/mcp", "CONTENT_TYPE" => "application/json", input: JSON.generate({ jsonrpc: "2.0", id: 1, method: "tools/list" }))
    assert_equal(401, mcp_unauth.status)

    # Authenticated MCP describe_schema hides PII email column from support agent
    mcp_ok = mock.post(
      "/mcp",
      "CONTENT_TYPE" => "application/json",
      "HTTP_AUTHORIZATION" => "Bearer mcp-secret",
      input: JSON.generate({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "describe_schema", arguments: {} }
      })
    )
    assert_equal(200, mcp_ok.status)
    rpc = JSON.parse(mcp_ok.body)
    payload = JSON.parse(rpc["result"]["content"].first["text"])
    cols = payload["tables"].first["columns"].map { |c| c["name"] }
    assert_equal(%w[id name], cols)
    assert_not_includes(cols, "email")
    assert_not_includes(cols, "password_digest")
  end
end
