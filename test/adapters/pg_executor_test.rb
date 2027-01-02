# frozen_string_literal: true

require_relative "../test_helper"
require "pg"
require "sqlql/adapters/pg/executor"

class PgExecutorTest < Test::Unit::TestCase
  class FakeResult
    def initialize(rows: [], scalar: nil, ntuples: nil)
      @rows = rows
      @scalar = scalar
      @ntuples = ntuples.nil? ? (rows.empty? ? (scalar.nil? ? 1 : 1) : rows.length) : ntuples
    end

    def ntuples
      @ntuples
    end

    def getvalue(_tuple, _field)
      @scalar
    end

    def to_a
      @rows
    end
  end

  class FakeConnection
    attr_reader :url, :executed, :exec_params_calls, :closed

    def initialize(url:, query_result: nil, proc_result: nil, error: nil)
      @url = url
      @query_result = query_result || FakeResult.new(scalar: nil)
      @proc_result = proc_result || FakeResult.new(rows: [])
      @error = error
      @executed = []
      @exec_params_calls = []
      @closed = false
    end

    def transaction
      @executed << "BEGIN"
      res = yield self
      @executed << "COMMIT"
      res
    end

    def exec(sql)
      @executed << sql
      if @error && !sql.start_with?("SET ")
        raise @error
      end

      @query_result
    end

    def exec_params(sql, params)
      @exec_params_calls << { sql: sql, params: params }
      raise @error if @error

      @proc_result
    end

    def close
      @closed = true
    end
  end

  def test_executes_query_with_statement_timeout_read_only_and_parses_json_agg
    conns = {}
    factory = lambda do |url|
      conns[url] = FakeConnection.new(
        url: url,
        query_result: FakeResult.new(scalar: '[{"id":1,"name":"Alice"},{"id":2,"name":"Bob"}]')
      )
    end

    executor = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://reader/app",
      write_url: "postgres://writer/app",
      statement_timeout_ms: 3000,
      connection_factory: factory
    )

    rows = executor.execute("SELECT JSON_AGG(t) FROM (SELECT id, name FROM users) t")
    assert_equal([{ "id" => 1, "name" => "Alice" }, { "id" => 2, "name" => "Bob" }], rows)
    assert_equal(["postgres://reader/app"], conns.keys)

    read_conn = conns["postgres://reader/app"]
    assert_includes(read_conn.executed, "SET TRANSACTION READ ONLY")
    assert_includes(read_conn.executed, "SET LOCAL statement_timeout = '3000ms'")
    assert_includes(read_conn.executed, "SELECT JSON_AGG(t) FROM (SELECT id, name FROM users) t")

    executor.close
    assert_true(read_conn.closed)
  end

  def test_json_agg_null_returns_empty_array
    conn = FakeConnection.new(url: "postgres://single/app", query_result: FakeResult.new(scalar: nil))
    executor = SQLQL::Adapters::Pg::Executor.new(
      url: "postgres://single/app",
      connection_factory: ->(_url) { conn }
    )

    assert_equal([], executor.execute("SELECT JSON_AGG(t) FROM (SELECT id FROM users WHERE false) t"))
  end

  def test_separates_read_url_and_write_url_and_supports_single_url_fallback
    conns = {}
    factory = lambda do |url|
      conns[url] = FakeConnection.new(
        url: url,
        query_result: FakeResult.new(scalar: '[{"id":1}]'),
        proc_result: FakeResult.new(rows: [{ "status" => "cancelled" }])
      )
    end

    # Split read/write URLs
    split_exec = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://aurora-reader/app",
      write_url: "postgres://aurora-writer/app",
      statement_timeout_ms: 2500,
      connection_factory: factory
    )

    assert_equal([{ "id" => 1 }], split_exec.execute("SELECT JSON_AGG(t) FROM (SELECT 1) t"))
    proc_res = split_exec.execute_procedure(
      schema: "app",
      function_name: "cancel_order",
      params: [101, "user_request"],
      correlation_comment: "/* sqlql_req=req-1 */"
    )
    assert_equal([{ "status" => "cancelled" }], proc_res)
    assert_equal(["postgres://aurora-reader/app", "postgres://aurora-writer/app"], conns.keys.sort)

    write_conn = conns["postgres://aurora-writer/app"]
    assert_includes(write_conn.executed, "SET LOCAL statement_timeout = '2500ms'")
    assert_not_includes(write_conn.executed, "SET TRANSACTION READ ONLY")
    call = write_conn.exec_params_calls.first
    assert_equal('/* sqlql_req=req-1 */ SELECT * FROM "app"."cancel_order"($1, $2)', call[:sql])
    assert_equal([101, "user_request"], call[:params])

    # Single URL fallback shares one connection
    single_conns = []
    single_exec = SQLQL::Adapters::Pg::Executor.new(
      url: "postgres://localhost/dev",
      connection_factory: lambda do |url|
        c = FakeConnection.new(
          url: url,
          query_result: FakeResult.new(scalar: "[]"),
          proc_result: FakeResult.new(rows: [{ "ok" => "t" }])
        )
        single_conns << c
        c
      end
    )
    single_exec.execute("SELECT JSON_AGG(t) FROM (SELECT 1) t")
    single_exec.execute_procedure(schema: "public", function_name: "ping", params: [])
    assert_equal(1, single_conns.length)
  end

  def test_sanitizes_pg_errors_into_core_execution_error
    pg_error = PG::UndefinedTable.new('ERROR: relation "secret_internal_tokens" does not exist')
    conn = FakeConnection.new(url: "postgres://reader/app", error: pg_error)
    executor = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://reader/app",
      connection_factory: ->(_url) { conn }
    )

    err = assert_raise(SQLQL::Core::ExecutionError) do
      executor.execute("SELECT JSON_AGG(t) FROM (SELECT 1) t")
    end
    assert_equal("database execution error", err.message)
    assert_no_match(/secret_internal_tokens/, err.message)

    timeout_err = PG::QueryCanceled.new("ERROR: canceling statement due to statement timeout")
    timeout_conn = FakeConnection.new(url: "postgres://reader/app", error: timeout_err)
    timeout_exec = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://reader/app",
      connection_factory: ->(_url) { timeout_conn }
    )

    terr = assert_raise(SQLQL::Core::ExecutionError) do
      timeout_exec.execute("SELECT JSON_AGG(t) FROM (SELECT 1) t")
    end
    assert_equal("query timed out", terr.message)

    conn_bad_exec = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://user:supersecret@db.internal/app",
      connection_factory: ->(_url) { raise PG::ConnectionBad, "could not connect to db.internal with password supersecret" }
    )
    cerr = assert_raise(SQLQL::Core::ExecutionError) do
      conn_bad_exec.execute("SELECT JSON_AGG(t) FROM (SELECT 1) t")
    end
    assert_equal("database execution error", cerr.message)
    assert_no_match(/supersecret/, cerr.message)
  end

  def test_execute_procedure_rejects_unsafe_identifiers
    conn = FakeConnection.new(url: "postgres://writer/app")
    executor = SQLQL::Adapters::Pg::Executor.new(
      write_url: "postgres://writer/app",
      connection_factory: ->(_url) { conn }
    )

    assert_raise(ArgumentError) do
      executor.execute_procedure(schema: "public", function_name: "cmd; DROP TABLE users", params: [])
    end
  end

  def test_passes_through_p0001_domain_errors_as_command_input_error
    fake_result = Object.new
    def fake_result.error_field(code)
      case code
      when PG::PG_DIAG_SQLSTATE then "P0002"
      when PG::PG_DIAG_MESSAGE_PRIMARY then "order not found"
      end
    end

    domain_err = PG::RaiseException.new("ERROR: order not found")
    domain_err.define_singleton_method(:result) { fake_result }

    conn = FakeConnection.new(url: "postgres://writer/app", error: domain_err)
    executor = SQLQL::Adapters::Pg::Executor.new(
      write_url: "postgres://writer/app",
      connection_factory: ->(_url) { conn }
    )

    err = assert_raise(SQLQL::Core::CommandInputError) do
      executor.execute_procedure(schema: "app", function_name: "cmd_cancel_order", params: [999])
    end
    assert_equal("order not found", err.message)
  end

  def test_read_your_own_writes_lsn_capture_and_writer_fallback_when_replica_lags
    read_conn = FakeConnection.new(url: "postgres://reader/app", query_result: FakeResult.new(scalar: "f"))
    write_conn = FakeConnection.new(
      url: "postgres://writer/app",
      query_result: FakeResult.new(scalar: '[{"id":1,"fresh":true}]'),
      proc_result: FakeResult.new(rows: [{ "ok" => "t" }])
    )
    # Return LSN on pg_current_wal_lsn() query from write_conn
    write_conn.define_singleton_method(:exec) do |sql|
      @executed << sql
      if sql.include?("pg_current_wal_lsn")
        FakeResult.new(scalar: "0/16B3748")
      else
        @query_result
      end
    end

    executor = SQLQL::Adapters::Pg::Executor.new(
      read_connection: read_conn,
      write_connection: write_conn,
      capture_write_lsn: true
    )

    executor.execute_procedure(schema: "app", function_name: "cmd_create_post", params: [])
    assert_equal("0/16B3748", executor.last_write_lsn)

    # Replica returns "f" (lagging behind 0/16B3748) -> falls back to writer connection (in READ ONLY tx)
    rows = executor.with_min_lsn("0/16B3748") do
      executor.execute("SELECT JSON_AGG(t) FROM (SELECT id, fresh FROM posts) t")
    end
    assert_equal([{ "id" => 1, "fresh" => true }], rows)
    assert(read_conn.executed.any? { |s| s.include?("pg_last_wal_replay_lsn() >= '0/16B3748'::pg_lsn") })
    assert(write_conn.executed.any? { |s| s.include?("SET TRANSACTION READ ONLY") })
    assert(write_conn.executed.any? { |s| s.include?("SELECT JSON_AGG(t)") })
  end

  def test_last_write_lsn_is_local_to_the_calling_fiber
    conn = FakeConnection.new(url: "shared", query_result: FakeResult.new(scalar: "0/ABC"))
    executor = SQLQL::Adapters::Pg::Executor.new(connection: conn, capture_write_lsn: true)
    executor.execute_procedure(schema: "app", function_name: "ping")
    assert_nil(Fiber.new { executor.last_write_lsn }.resume)
    assert_equal("0/ABC", executor.last_write_lsn)
  end

  def test_execute_tabular_extracts_column_metadata_and_values_in_read_only_tx
    tabular_result = Object.new
    def tabular_result.nfields = 3
    def tabular_result.ntuples = 2
    def tabular_result.fname(i) = %w[id amount note][i]
    def tabular_result.ftype(i) = [20, 1700, 25][i]
    def tabular_result.fmod(i) = [-1, (10 << 16) + 2 + 4, -1][i]
    def tabular_result.column_values(i) = [["1", "2"], ["12.34", nil], %w[a b]][i]

    conn = FakeConnection.new(url: "postgres://reader/app", query_result: tabular_result)
    executor = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://reader/app",
      statement_timeout_ms: 1500,
      connection_factory: ->(_url) { conn }
    )

    res = executor.execute_tabular("SELECT id, amount, note FROM orders")
    assert_equal(2, res.row_count)
    assert_equal(%w[id amount note], res.columns.map { |c| c.name })
    assert_equal(%w[int8 numeric text], res.columns.map { |c| c.pg_type })
    assert_equal([20, 1700, 25], res.columns.map { |c| c.pg_oid })
    assert_equal([["1", "2"], ["12.34", nil], %w[a b]], res.column_values)
    assert_includes(conn.executed, "SET TRANSACTION READ ONLY")
    assert_includes(conn.executed, "SET LOCAL statement_timeout = '1500ms'")
  end

  def test_query_and_command_cannot_overlap_on_a_shared_connection
    conn = FakeConnection.new(url: "shared")
    executor = SQLQL::Adapters::Pg::Executor.new(connection: conn)
    entered = Queue.new
    release = Queue.new
    conn.define_singleton_method(:exec) do |sql|
      if sql == "SELECT 1"
        entered << true
        release.pop
      end
      super(sql)
    end

    reader = Thread.new { executor.execute("SELECT 1") }
    assert(entered.pop(timeout: 2))
    writer = Thread.new { executor.execute_procedure(schema: "app", function_name: "ping") }
    Thread.pass while writer.status == "run"
    release << true
    reader.value
    writer.value
    assert_equal(%w[BEGIN COMMIT BEGIN COMMIT], conn.executed.grep(/BEGIN|COMMIT/))
  ensure
    release.close
    reader&.join
    writer&.join
  end

  def test_postgres_text_fallback_type_names
    types = SQLQL::Adapters::Pg::Executor::PG_OID_TYPES
    assert_equal(%w[inet int4[] text[] interval timetz], types.values_at(869, 1007, 1009, 1186, 1266))
  end
end
