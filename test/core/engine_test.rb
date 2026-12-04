# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class CoreCTEBuilderAndEngineTest < Test::Unit::TestCase
  class RecordingExecutor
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
        anonymous: :public,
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
            SQLQL::Core::ColumnSpec.new(name: :created_at, label: :internal),
            SQLQL::Core::ColumnSpec.new(name: :email, label: :pii)
          ],
          policy: ->(ctx, q) { "is_public = true OR id = #{q.literal(ctx[:user_id])}" }
        ),
        SQLQL::Core::TableConfig.new(
          name: :posts,
          columns: %w[id user_id title],
          policy: nil
        )
      ],
      virtual_ctes: [
        SQLQL::Core::VirtualCTE.new(
          name: :myself,
          builder: ->(ctx, q) { "SELECT #{q.literal(ctx[:user_id])} AS user_id" }
        )
      ],
      label_policy: @label_policy
    )
  end

  def test_cte_builder_filters_columns_by_role_label_and_builds_virtual_cte
    builder = SQLQL::Core::CTEBuilder.new(
      schema: @schema,
      context: { user_id: 7 },
      role: "anonymous",
      parser: @parser
    )

    wrapped = builder.build("SELECT * FROM users JOIN myself ON users.id = myself.user_id")
    assert_match(/"users" AS \(SELECT id, name FROM public\.users WHERE is_public = true OR id = 7\)/, wrapped)
    assert_no_match(/email/, wrapped)
    assert_no_match(/created_at/, wrapped)
    assert_match(/"myself" AS \(SELECT 7 AS user_id\)/, wrapped)
  end

  def test_engine_enforces_require_why_and_records_audit_event
    executor = RecordingExecutor.new(rows: [{ "id" => 1, "name" => "Alice" }])
    audit_logger = MemoryAuditLogger.new
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: executor,
      require_why: true,
      max_rows: 100,
      audit_logger: audit_logger
    )

    missing_why = engine.execute_query(
      SQLQL::Core::QueryRequest.new(sql: "SELECT id, name FROM users", context: { user_id: 1 }, role: "anonymous")
    )
    assert_equal(400, missing_why.status)
    assert_equal("why is required", missing_why.error)

    ok = engine.execute_query(
      SQLQL::Core::QueryRequest.new(
        sql: "SELECT id, name FROM users",
        context: { user_id: 1 },
        role: "anonymous",
        actor: "agent:cs-bot",
        why: "Ticket #100 user lookup",
        request_id: "req-42*/DROP"
      )
    )
    assert_equal(200, ok.status)
    assert_equal(1, ok.rows.length)
    assert_equal(1, audit_logger.events.length)
    assert_equal("Ticket #100 user lookup", audit_logger.events.first.why)
    assert_equal(["users"], audit_logger.events.first.tables)
    assert_match(%r{\A/\* sqlql_req=req-42DROP \*/ WITH }, executor.executed_sqls.first)
  end

  def test_engine_rejects_pii_column_for_support_role_with_403
    executor = RecordingExecutor.new(rows: [])
    engine = SQLQL::Core::Engine.new(schema: @schema, parser: @parser, executor: executor)

    res = engine.execute_query(
      SQLQL::Core::QueryRequest.new(
        sql: "SELECT u.email FROM users u",
        context: { user_id: 1 },
        role: "support"
      )
    )
    assert_equal(403, res.status)
    assert_match(/users\.email \(pii\)/, res.error)
    assert_empty(executor.executed_sqls)
  end

  def test_engine_sanitizes_execution_error_and_enforces_max_rows
    err_engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: RecordingExecutor.new(error: SQLQL::Core::ExecutionError.new("relation secret does not exist"))
    )
    err_res = err_engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SELECT id FROM users", context: { user_id: 1 }))
    assert_equal(500, err_res.status)
    assert_equal("query execution failed", err_res.error)

    limit_engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: RecordingExecutor.new(rows: [{ "id" => 1 }, { "id" => 2 }, { "id" => 3 }]),
      max_rows: 2
    )
    limit_res = limit_engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SELECT id FROM posts"))
    assert_equal(413, limit_res.status)
    assert_match(/max_rows=2/, limit_res.error)
  end
end
