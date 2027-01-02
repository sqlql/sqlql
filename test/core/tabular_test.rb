# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/core"
require "sqlql/adapters/pg_query/parser"

class TabularQueryTest < Test::Unit::TestCase
  class TabularStubExecutor
    attr_reader :executed_sqls, :tabular_sqls

    def initialize(rows: [], tabular: nil, error: nil)
      @rows = rows
      @tabular = tabular
      @error = error
      @executed_sqls = []
      @tabular_sqls = []
    end

    def execute(sql)
      @executed_sqls << sql
      raise @error if @error

      @rows
    end

    def execute_tabular(sql)
      @tabular_sqls << sql
      raise @error if @error

      @tabular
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
    @label_policy = SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
    @schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :users,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :name, label: :public, type: "text"),
            SQLQL::Core::ColumnSpec.new(name: :email, label: :pii, type: "text")
          ],
          policy: ->(ctx, q) { "id = #{q.literal(ctx[:user_id])}" }
        )
      ],
      label_policy: @label_policy
    )
    @audit_logger = MemoryAuditLogger.new
  end

  def test_cte_builder_build_tabular_wraps_without_json_agg_and_supports_user_ctes
    builder = SQLQL::Core::CTEBuilder.new(
      schema: @schema,
      context: { user_id: 7 },
      role: "support",
      max_rows: 100,
      parser: @parser
    )

    sql = builder.build_tabular("WITH active AS (SELECT id, name FROM users) SELECT * FROM active")
    assert_not_includes(sql, "JSON_AGG")
    assert_includes(sql, 'WITH "users" AS (SELECT id, name FROM public.users WHERE id = 7)')
    assert_includes(sql, "SELECT * FROM (WITH active AS (SELECT id, name FROM users) SELECT * FROM active) __sqlql_user_query LIMIT 101")
  end

  def test_engine_execute_tabular_query_uses_direct_tabular_executor_and_enforces_policies
    tabular = SQLQL::Core::TabularResult.new(
      columns: [
        SQLQL::Core::TabularColumn.new(name: "id", pg_type: "int8", pg_oid: 20, pg_mod: -1),
        SQLQL::Core::TabularColumn.new(name: "name", pg_type: "text", pg_oid: 25, pg_mod: -1)
      ],
      column_values: [[1, 2], %w[Alice Bob]],
      row_count: 2
    )
    executor = TabularStubExecutor.new(tabular: tabular)
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: executor,
      require_why: true,
      max_rows: 10,
      audit_logger: @audit_logger
    )

    req = SQLQL::Core::QueryRequest.new(
      sql: "SELECT id, name FROM users",
      context: { user_id: 1 },
      role: "support",
      actor: "analyst:1",
      why: "export analytics",
      request_id: "req-tab-1"
    )
    res = engine.execute_tabular_query(req, tabular_executor: executor)
    assert_equal(200, res.status)
    assert_equal(2, res.tabular.row_count)
    assert_equal(%w[id name], res.tabular.columns.map { |c| c.name })
    assert_equal(1, executor.tabular_sqls.length)
    assert_equal(0, executor.executed_sqls.length)
    assert_includes(executor.tabular_sqls.first, "/* sqlql_req=req-tab-1 */")
    assert_not_includes(executor.tabular_sqls.first, "JSON_AGG")
    assert_equal(1, @audit_logger.events.length)
    assert_equal(2, @audit_logger.events.first.row_count)

    # PII column still blocked with 403
    pii_req = SQLQL::Core::QueryRequest.new(
      sql: "SELECT email FROM users",
      context: { user_id: 1 },
      role: "support",
      why: "try pii"
    )
    pii_res = engine.execute_tabular_query(pii_req, tabular_executor: executor)
    assert_equal(403, pii_res.status)

    # Missing why still rejected with 400
    no_why = SQLQL::Core::QueryRequest.new(sql: "SELECT id FROM users", context: { user_id: 1 }, role: "support")
    assert_equal(400, engine.execute_tabular_query(no_why, tabular_executor: executor).status)
  end

  def test_engine_execute_tabular_query_enforces_max_rows_and_sanitizes_errors
    big_tabular = SQLQL::Core::TabularResult.new(
      columns: [SQLQL::Core::TabularColumn.new(name: "id", pg_type: "int8")],
      column_values: [[1, 2, 3]],
      row_count: 3
    )
    exec_big = TabularStubExecutor.new(tabular: big_tabular)
    engine_big = SQLQL::Core::Engine.new(schema: @schema, parser: @parser, executor: exec_big, max_rows: 2)
    req = SQLQL::Core::QueryRequest.new(sql: "SELECT id FROM users", context: { user_id: 1 }, role: "support")

    res_413 = engine_big.execute_tabular_query(req, tabular_executor: exec_big)
    assert_equal(413, res_413.status)
    assert_match(/max_rows=2/, res_413.error)

    exec_err = TabularStubExecutor.new(error: SQLQL::Core::ExecutionError.new("relation secret_table missing"))
    engine_err = SQLQL::Core::Engine.new(schema: @schema, parser: @parser, executor: exec_err)
    res_500 = engine_err.execute_tabular_query(req, tabular_executor: exec_err)
    assert_equal(500, res_500.status)
    assert_equal("query execution failed", res_500.error)
  end

  def test_engine_execute_tabular_query_falls_back_to_json_executor_and_type_inferrer
    executor = TabularStubExecutor.new(rows: [])
    engine = SQLQL::Core::Engine.new(schema: @schema, parser: @parser, executor: executor)
    req = SQLQL::Core::QueryRequest.new(sql: "SELECT id, name FROM users", context: { user_id: 1 }, role: "support")

    res = engine.execute_tabular_query(req, tabular_executor: nil)
    assert_equal(200, res.status)
    assert_equal(0, res.tabular.row_count)
    assert_equal(%w[id name], res.tabular.columns.map { |c| c.name })
    assert_equal(%w[bigint text], res.tabular.columns.map { |c| c.pg_type })
  end

  def test_symbol_keys_and_explicit_string_values
    rows = [{ a: false, b: 1 }, { "a" => nil, a: true, "b" => false, b: 2 }]
    assert_equal([[false, nil], [1, false]], SQLQL::Core::TabularResult.from_rows(rows).column_values)
  end
end
