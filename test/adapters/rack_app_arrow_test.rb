# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"
require "sqlql/adapters/arrow"

class RackAppArrowTest < Test::Unit::TestCase
  class StubJsonOnlyExecutor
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

  class StubTabularExecutor < StubJsonOnlyExecutor
    attr_reader :tabular_sqls, :seen_min_lsns

    def initialize(rows: [], tabular: nil, error: nil)
      super(rows: rows, error: error)
      @tabular = tabular
      @tabular_sqls = []
      @seen_min_lsns = []
    end

    def execute_tabular(sql)
      @tabular_sqls << sql
      raise @error if @error

      @tabular
    end

    def with_min_lsn(lsn)
      @seen_min_lsns << lsn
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

  def default_tabular
    SQLQL::Core::TabularResult.new(
      columns: [
        SQLQL::Core::TabularColumn.new(name: "id", pg_type: "int8", pg_oid: 20, pg_mod: -1),
        SQLQL::Core::TabularColumn.new(name: "name", pg_type: "text", pg_oid: 25, pg_mod: -1)
      ],
      column_values: [[1, 2], %w[Alice Bob]],
      row_count: 2
    )
  end

  def build_mock(
    arrow: true,
    arrow_batch_size: 65_536,
    tabular: default_tabular,
    rows: [{ "id" => 1, "name" => "Alice" }],
    json_only_executor: false,
    error: nil,
    require_why: false,
    max_rows: nil,
    max_response_bytes: nil,
    authenticator: nil,
    with_live_query: false
  )
    @executor = if json_only_executor
      StubJsonOnlyExecutor.new(rows: rows, error: error)
    else
      StubTabularExecutor.new(rows: rows, tabular: tabular, error: error)
    end
    @engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      require_why: require_why,
      max_rows: max_rows,
      audit_logger: @audit_logger
    )
    live_mgr = with_live_query ? SQLQL::Core::LiveQueryManager.new(engine: @engine) : nil
    app = SQLQL::Adapters::Rack::App.new(
      engine: @engine,
      executor: @executor,
      authenticator: authenticator,
      default_role: "support",
      max_response_bytes: max_response_bytes,
      live_query_manager: live_mgr,
      sse_max_events: 1,
      arrow: arrow,
      arrow_batch_size: arrow_batch_size
    )
    Rack::MockRequest.new(app)
  end

  def test_arrow_is_opt_in_and_disabled_by_default
    req = build_mock(arrow: false)
    res = req.post(
      "/sqlql?format=arrow",
      "HTTP_ACCEPT" => SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE,
      input: "SELECT id, name FROM users"
    )
    assert_equal(200, res.status)
    assert_equal("application/json; charset=utf-8", res.headers["content-type"])
    assert_nil(res.headers["vary"])
    assert_equal([{ "id" => 1, "name" => "Alice" }], JSON.parse(res.body))
  end

  data("POST" => "POST", "QUERY" => "QUERY")
  def test_accept_header_negotiates_arrow_stream_and_file(method)
    req = build_mock(arrow: true)

    stream_res = req.request(
      method,
      "/sqlql",
      "CONTENT_TYPE" => "application/sql",
      "HTTP_ACCEPT" => SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE,
      "HTTP_X_REQUEST_ID" => "req-arrow-1",
      input: "SELECT id, name FROM users"
    )
    assert_equal(200, stream_res.status)
    assert_equal(SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE, stream_res.headers["content-type"])
    assert_equal("Accept", stream_res.headers["vary"])
    assert_equal("req-arrow-1", stream_res.headers["x-request-id"])
    assert_equal(1, @executor.tabular_sqls.length)
    assert_not_includes(@executor.tabular_sqls.first, "JSON_AGG")

    decoded_stream = SQLQL::Adapters::Arrow.decode_stream(stream_res.body)
    assert_equal([1, 2], decoded_stream.column("id"))
    assert_equal(%w[Alice Bob], decoded_stream.column("name"))

    file_res = req.request(
      method,
      "/sqlql",
      "CONTENT_TYPE" => "application/sql",
      "HTTP_ACCEPT" => SQLQL::Adapters::Arrow::FILE_MEDIA_TYPE,
      input: "SELECT id, name FROM users"
    )
    assert_equal(200, file_res.status)
    assert_equal(SQLQL::Adapters::Arrow::FILE_MEDIA_TYPE, file_res.headers["content-type"])
    decoded_file = SQLQL::Adapters::Arrow.decode_file(file_res.body)
    assert_equal([{ "id" => 1, "name" => "Alice" }, { "id" => 2, "name" => "Bob" }], decoded_file.to_rows)
  end

  def test_accept_quality_weights_wildcards_and_406
    req = build_mock(arrow: true)

    # Wildcard prefers JSON and sets Vary: Accept
    wild = req.post("/sqlql", "HTTP_ACCEPT" => "*/*", input: "SELECT id, name FROM users")
    assert_equal(200, wild.status)
    assert_equal("application/json; charset=utf-8", wild.headers["content-type"])
    assert_equal("Accept", wild.headers["vary"])

    # Higher q for Arrow stream wins over JSON
    q_arrow = req.post(
      "/sqlql",
      "HTTP_ACCEPT" => "application/json;q=0.5, application/vnd.apache.arrow.stream;q=0.9",
      input: "SELECT id, name FROM users"
    )
    assert_equal(200, q_arrow.status)
    assert_equal(SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE, q_arrow.headers["content-type"])

    # q=0 excludes JSON, picks Arrow file
    q_zero = req.post(
      "/sqlql",
      "HTTP_ACCEPT" => "application/json;q=0, application/vnd.apache.arrow.file;q=0.8",
      input: "SELECT id, name FROM users"
    )
    assert_equal(200, q_zero.status)
    assert_equal(SQLQL::Adapters::Arrow::FILE_MEDIA_TYPE, q_zero.headers["content-type"])

    # Unsupported media type returns 406 Not Acceptable JSON error
    not_acc = req.post("/sqlql", "HTTP_ACCEPT" => "application/xml", input: "SELECT id, name FROM users")
    assert_equal(406, not_acc.status)
    assert_equal("application/json; charset=utf-8", not_acc.headers["content-type"])
    assert_match(/not acceptable/i, JSON.parse(not_acc.body)["error"])
  end

  def test_explicit_query_param_and_json_body_format_options
    req = build_mock(arrow: true)

    # ?format=arrow overrides Accept: */*
    q_stream = req.post("/sqlql?format=arrow", "HTTP_ACCEPT" => "*/*", input: "SELECT id, name FROM users")
    assert_equal(200, q_stream.status)
    assert_equal(SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE, q_stream.headers["content-type"])

    q_file = req.post("/sqlql?format=arrow-file", "HTTP_ACCEPT" => "application/json", input: "SELECT id, name FROM users")
    assert_equal(200, q_file.status)
    assert_equal(SQLQL::Adapters::Arrow::FILE_MEDIA_TYPE, q_file.headers["content-type"])

    # JSON body format field
    body_arrow = req.post(
      "/sqlql",
      "CONTENT_TYPE" => "application/json",
      input: JSON.generate({ sql: "SELECT id, name FROM users", format: "feather" })
    )
    assert_equal(200, body_arrow.status)
    assert_equal(SQLQL::Adapters::Arrow::FILE_MEDIA_TYPE, body_arrow.headers["content-type"])

    # Conflicting query & body formats fail closed with 400
    conflict = req.post(
      "/sqlql?format=json",
      "CONTENT_TYPE" => "application/json",
      input: JSON.generate({ sql: "SELECT id, name FROM users", format: "arrow" })
    )
    assert_equal(400, conflict.status)
    assert_match(/conflicting format/, JSON.parse(conflict.body)["error"])

    # Unsupported format fails closed with 400
    bad = req.post("/sqlql?format=parquet", input: "SELECT id, name FROM users")
    assert_equal(400, bad.status)
    assert_match(/unsupported format/, JSON.parse(bad.body)["error"])

    # Non-string format in JSON body returns 400
    bad_type = req.post(
      "/sqlql",
      "CONTENT_TYPE" => "application/json",
      input: JSON.generate({ sql: "SELECT id, name FROM users", format: 123 })
    )
    assert_equal(400, bad_type.status)
  end

  def test_arrow_enforces_auth_why_labels_limits_lsn_and_audit
    auth = ->(tok) { tok == "ok" ? { context: { user_id: 1 }, role: "support", actor: "analyst:alice" } : nil }
    req = build_mock(arrow: true, require_why: true, max_rows: 1, authenticator: auth)

    # 401 unauthorized
    assert_equal(401, req.post("/sqlql?format=arrow", input: "SELECT id FROM users").status)

    # 400 missing why
    r400 = req.post("/sqlql?format=arrow", "HTTP_AUTHORIZATION" => "Bearer ok", input: "SELECT id FROM users")
    assert_equal(400, r400.status)
    assert_equal("application/json; charset=utf-8", r400.headers["content-type"])

    # 403 PII column
    r403 = req.post(
      "/sqlql?format=arrow",
      "HTTP_AUTHORIZATION" => "Bearer ok",
      "HTTP_X_SQLQL_WHY" => "read email",
      input: "SELECT email FROM users"
    )
    assert_equal(403, r403.status)
    assert_equal("application/json; charset=utf-8", r403.headers["content-type"])

    # 413 max_rows exceeded (default_tabular has 2 rows > max_rows: 1)
    r413_rows = req.post(
      "/sqlql?format=arrow",
      "HTTP_AUTHORIZATION" => "Bearer ok",
      "HTTP_X_SQLQL_WHY" => "too many rows",
      "HTTP_X_SQLQL_MIN_LSN" => "0/16B3748",
      input: "SELECT id, name FROM users"
    )
    assert_equal(413, r413_rows.status)
    assert_equal(["0/16B3748"], @executor.seen_min_lsns)

    # 413 max_response_bytes exceeded
    req_bytes = build_mock(arrow: true, max_response_bytes: 32)
    r413_bytes = req_bytes.post("/sqlql?format=arrow", input: "SELECT id, name FROM users")
    assert_equal(413, r413_bytes.status)
    assert_match(/max_response_bytes=32/, JSON.parse(r413_bytes.body)["error"])

    # 500 sanitized DB error
    req_err = build_mock(arrow: true, error: SQLQL::Core::ExecutionError.new("secret internal failure"))
    r500 = req_err.post("/sqlql?format=arrow", input: "SELECT id FROM users")
    assert_equal(500, r500.status)
    assert_equal({ "error" => "query execution failed" }, JSON.parse(r500.body))
  end

  def test_arrow_falls_back_cleanly_with_json_only_executor
    req = build_mock(
      arrow: true,
      json_only_executor: true,
      rows: [{ "id" => 10, "name" => "Carol" }]
    )
    res = req.post("/sqlql?format=arrow", input: "SELECT id, name FROM users")
    assert_equal(200, res.status)
    decoded = SQLQL::Adapters::Arrow.decode_stream(res.body)
    assert_equal([10], decoded.column("id"))
    assert_equal(["Carol"], decoded.column("name"))
    assert_equal(SQLQL::Adapters::Arrow::Types::INT64, decoded.schema.fields[0].type)
    assert_equal(SQLQL::Adapters::Arrow::Types::UTF8, decoded.schema.fields[1].type)
  end

  def test_live_query_keeps_sse_and_rejects_arrow_with_406
    req = build_mock(arrow: true, with_live_query: true)

    sse = req.post(
      "/sqlql",
      "HTTP_ACCEPT" => "text/event-stream",
      input: "SELECT id, name FROM users EMIT CHANGES"
    )
    assert_equal(200, sse.status)
    assert_equal("text/event-stream; charset=utf-8", sse.headers["content-type"])

    arrow_explicit = req.post(
      "/sqlql?format=arrow",
      input: "SELECT id, name FROM users EMIT CHANGES"
    )
    assert_equal(406, arrow_explicit.status)
    assert_match(/EMIT CHANGES/, JSON.parse(arrow_explicit.body)["error"])

    arrow_accept = req.post(
      "/sqlql",
      "HTTP_ACCEPT" => SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE,
      input: "SELECT id, name FROM users EMIT CHANGES"
    )
    assert_equal(406, arrow_accept.status)
  end
end
