# frozen_string_literal: true

# Standalone Spinel-compiled native binary smoke test that links `libpq` directly
# via Spinel FFI and executes `SQLQL::Core::Engine` (CTE Sandbox + Row Policy +
# LabelAuth) against a real PostgreSQL server with ZERO CRuby runtime.

require "json"
require_relative "../lib/sqlql/core"
require_relative "../lib/sqlql/adapters/spinel_ffi/libpq"

class MinimalSelectParser
  def parse(sql)
    if sql.include?("email")
      node = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "users")],
        column_refs: [SQLQL::Core::Parser::ColumnRef.new(column: "email")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: node)
    end

    node = SQLQL::Core::Parser::SelectNode.new(
      select: true,
      table_refs: [SQLQL::Core::Parser::TableRef.new(name: "users")],
      column_refs: []
    )
    SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: node)
  end
end

db_url = ARGV[0]
if db_url.nil? || db_url.empty?
  puts "usage: spinel_native_pg_smoke <postgres_conninfo>"
  exit 1
end

label_policy = SQLQL::Core::LabelPolicy.new(
  roles: {
    support: :internal,
    admin: :pii
  }
)

schema = SQLQL::Core::Schema.new(
  tables: [
    SQLQL::Core::TableConfig.new(
      name: :users,
      columns: [
        SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
        SQLQL::Core::ColumnSpec.new(name: :tenant_id, label: :public, type: "bigint"),
        SQLQL::Core::ColumnSpec.new(name: :name, label: :public, type: "text"),
        SQLQL::Core::ColumnSpec.new(name: :email, label: :pii, type: "text")
      ],
      policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
    )
  ],
  label_policy: label_policy
)

executor = SQLQL::Adapters::SpinelFFI::LibpqExecutor.new(read_url: db_url, statement_timeout_ms: 2000)
engine = SQLQL::Core::Engine.new(
  schema: schema,
  parser: MinimalSelectParser.new,
  executor: executor
)

ok = engine.execute_query(
  SQLQL::Core::QueryRequest.new(
    sql: "SELECT * FROM users ORDER BY id",
    context: { tenant_id: 1 },
    role: "support",
    actor: "spinel-native-binary",
    why: "native libpq smoke test",
    request_id: "spinel-req-1"
  )
)

denied = engine.execute_query(
  SQLQL::Core::QueryRequest.new(
    sql: "SELECT email FROM users",
    context: { tenant_id: 1 },
    role: "support",
    actor: "spinel-native-binary",
    why: "try pii",
    request_id: "spinel-req-2"
  )
)

executor.close

puts JSON.generate({
  "ok_status" => ok.status,
  "rows" => ok.rows,
  "denied_status" => denied.status
})
