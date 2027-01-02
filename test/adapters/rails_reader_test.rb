# frozen_string_literal: true

require_relative "../test_helper"
begin
  require "bigdecimal"
rescue LoadError
  nil
end
require "json"
require "open3"
require "rack"
require "socket"
require "stringio"
require "timeout"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"
require "sqlql/adapters/rails/reader"

class RailsReaderTest < Test::Unit::TestCase
  # Minimal HTTP/1.1 streaming server over TCPServer for testing real Net::HTTP
  # transport (QUERY/POST, chunked responses, SSE streaming, chunk splitting,
  # disconnects, and server-side Rack body.close on client disconnect).
  class MiniRackHttpServer
    attr_reader :port, :requests

    def initialize(app, chunk_size: nil, drop_after_events: nil)
      @app = app
      @chunk_size = chunk_size
      @drop_after_events = drop_after_events
      @requests = []
      @mutex = Mutex.new
      @server = TCPServer.new("127.0.0.1", 0)
      @port = @server.addr[1]
      @running = true
      @threads = []
      @accept_thread = Thread.new { accept_loop }
    end

    def url(path = "/sqlql")
      "http://127.0.0.1:#{@port}#{path}"
    end

    def stop
      @running = false
      @server.close unless @server.closed?
      @accept_thread.join(2)
      @threads.each { |t| t.join(2) }
    end

    private

    def accept_loop
      while @running
        begin
          socket = @server.accept
        rescue IOError, Errno::EBADF
          break
        end
        @threads << Thread.new(socket) { |s| handle_client(s) }
      end
    end

    def handle_client(socket)
      req_line = socket.gets
      return if req_line.nil?

      method, target, _proto = req_line.strip.split(" ", 3)
      headers = {}
      while (line = socket.gets)
        break if line == "\r\n" || line == "\n"

        k, v = line.split(":", 2)
        headers[k.strip.downcase] = v.to_s.strip unless k.nil?
      end

      content_length = headers["content-length"].to_i
      raw_body = content_length > 0 ? socket.read(content_length).to_s : ""

      path, query_string = target.split("?", 2)
      env = {
        "REQUEST_METHOD" => method,
        "PATH_INFO" => path,
        "QUERY_STRING" => query_string.to_s,
        "SCRIPT_NAME" => "",
        "SERVER_NAME" => "127.0.0.1",
        "SERVER_PORT" => @port.to_s,
        "rack.url_scheme" => "http",
        "rack.input" => StringIO.new(raw_body),
        "rack.errors" => StringIO.new
      }
      headers.each do |k, v|
        if k == "content-type"
          env["CONTENT_TYPE"] = v
        elsif k == "content-length"
          env["CONTENT_LENGTH"] = v
        else
          env["HTTP_#{k.upcase.tr('-', '_')}"] = v
        end
      end

      req_num = @mutex.synchronize do
        @requests << { method: method, path: path, headers: headers, body: raw_body }
        @requests.length
      end

      status, resp_headers, body = @app.call(env)
      write_response(socket, status, resp_headers, body, req_num)
    rescue IOError, SystemCallError
      nil
    ensure
      socket.close unless socket.closed?
    end

    def write_response(socket, status, resp_headers, body, req_num)
      is_sse = resp_headers["content-type"].to_s.include?("text/event-stream")
      socket.write("HTTP/1.1 #{status} #{status_text(status)}\r\n")
      resp_headers.each do |k, v|
        next if k.downcase == "content-length" || k.downcase == "transfer-encoding"

        socket.write("#{k}: #{v}\r\n")
      end
      socket.write("Transfer-Encoding: chunked\r\n")
      socket.write("Connection: close\r\n\r\n")
      socket.flush

      # Monitor peer close concurrently for SSE streams so closing the client
      # socket unblocks body.each (which may be waiting on Queue#pop) promptly.
      monitor = nil
      if is_sse && body.respond_to?(:close)
        monitor = Thread.new do
          begin
            socket.read(1)
          rescue IOError, SystemCallError
            nil
          ensure
            body.close
          end
        end
      end

      events_sent = 0
      drop_limit = @drop_after_events.is_a?(Proc) ? @drop_after_events.call(req_num) : @drop_after_events
      begin
        body.each do |chunk|
          write_chunked(socket, chunk)
          events_sent += 1
          if !drop_limit.nil? && events_sent >= drop_limit
            socket.close
            return
          end
        end
        socket.write("0\r\n\r\n")
        socket.flush
      ensure
        body.close if body.respond_to?(:close)
        monitor&.kill
      end
    end

    def write_chunked(socket, chunk)
      bytes = chunk.b
      if @chunk_size && @chunk_size > 0
        offset = 0
        while offset < bytes.bytesize
          slice = bytes.byteslice(offset, @chunk_size)
          socket.write("#{slice.bytesize.to_s(16)}\r\n")
          socket.write(slice)
          socket.write("\r\n")
          socket.flush
          offset += slice.bytesize
        end
      else
        socket.write("#{bytes.bytesize.to_s(16)}\r\n")
        socket.write(bytes)
        socket.write("\r\n")
        socket.flush
      end
    end

    def status_text(code)
      { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found",
        405 => "Method Not Allowed", 413 => "Payload Too Large", 415 => "Unsupported Media Type", 500 => "Internal Server Error" }[code] || "Status"
    end
  end

  FakeClause = Data.define(:empty?, :ast)

  class FakeRecord
    attr_reader :attributes

    def initialize(attrs)
      @attributes = attrs
      @readonly = false
    end

    def readonly!
      @readonly = true
    end

    def readonly?
      @readonly
    end
  end

  class FakeModel
    def self.table_name
      "posts"
    end

    def self.instantiate(row)
      FakeRecord.new(row)
    end
  end

  class FakeRelation
    attr_reader :model, :select_values, :from_clause, :eager_load_values,
      :includes_values, :preload_values, :joins_values, :left_outer_joins_values,
      :references_values, :with_values, :lock_value, :having_clause, :group_values,
      :annotate_values, :where_clause, :order_values, :limit_value, :offset_value

    def initialize(
      sql:,
      model: FakeModel,
      select_values: %i[id title],
      from_clause: FakeClause.new(true, nil),
      eager_load_values: [],
      includes_values: [],
      preload_values: [],
      joins_values: [],
      left_outer_joins_values: [],
      references_values: [],
      with_values: [],
      lock_value: nil,
      having_clause: FakeClause.new(true, nil),
      group_values: [],
      annotate_values: [],
      where_clause: FakeClause.new(true, nil),
      order_values: [:id],
      limit_value: nil,
      offset_value: nil
    )
      @sql = sql
      @model = model
      @select_values = select_values
      @from_clause = from_clause
      @eager_load_values = eager_load_values
      @includes_values = includes_values
      @preload_values = preload_values
      @joins_values = joins_values
      @left_outer_joins_values = left_outer_joins_values
      @references_values = references_values
      @with_values = with_values
      @lock_value = lock_value
      @having_clause = having_clause
      @group_values = group_values
      @annotate_values = annotate_values
      @where_clause = where_clause
      @order_values = order_values
      @limit_value = limit_value
      @offset_value = offset_value
    end

    def to_sql
      @sql
    end
  end

  def setup
    @rows = [{ "id" => 1, "title" => "O'Brien" }]
    @utc_response = [{
      "winter_utc" => true,
      "summer_utc" => true,
      "winter_sample" => "2026-01-01T00:00:00+00:00",
      "summer_sample" => "2026-07-01T00:00:00+00:00"
    }]
    @audit_events = []
    @seen_min_lsns = []
    @servers = []
  end

  def teardown
    @servers.each(&:stop)
  end

  # --- SSEParser unit tests ------------------------------------------------

  def test_sse_parser_reassembles_frames_split_across_arbitrary_chunks
    parser = SQLQL::Adapters::Rails::Reader::SSEParser.new
    raw = ": keepalive\r\n" \
          "id: 1\r\n" \
          "event: snapshot\r\n" \
          "data: {\"rows\":[{\"title\":\"日本語\"}]}\r\n" \
          "\r\n" \
          "event: update\n" \
          "data: line1\n" \
          "data: line2\n" \
          "\n"

    events = []
    # Feed 1 byte at a time to stress-test split \r\n and multi-byte UTF-8.
    raw.b.each_byte do |byte|
      parser.feed(byte.chr) { |ev| events << ev }
    end
    parser.finish

    assert_equal 2, events.length
    assert_equal({ event: "snapshot", data: '{"rows":[{"title":"日本語"}]}', id: "1" }, events[0])
    assert_equal({ event: "update", data: "line1\nline2", id: "1" }, events[1])
  end

  # --- Client-side relation guardrails ------------------------------------

  def test_relation_guardrails_reject_unsupported_scopes_before_dispatch
    server = start_server
    reader = SQLQL::Adapters::Rails::Reader.new(
      url: server.url,
      token: "tenant1",
      verify_utc: false,
      allowed_models: [FakeModel],
      max_limit: 50,
      require_order: true
    )

    bad_cases = {
      not_a_relation: "SELECT 1",
      missing_select: FakeRelation.new(sql: "SELECT * FROM posts", select_values: [], limit_value: 5),
      star_select: FakeRelation.new(sql: "SELECT * FROM posts", select_values: ["*"], limit_value: 5),
      fragment_select: FakeRelation.new(sql: "SELECT id, pg_sleep(0) FROM posts", select_values: ["id, pg_sleep(0)"], limit_value: 5),
      custom_from: FakeRelation.new(sql: "SELECT id FROM other", from_clause: FakeClause.new(false, nil), limit_value: 5),
      eager_load: FakeRelation.new(sql: "SELECT id FROM posts", eager_load_values: [:comments], limit_value: 5),
      includes: FakeRelation.new(sql: "SELECT id FROM posts", includes_values: [:comments], limit_value: 5),
      preload: FakeRelation.new(sql: "SELECT id FROM posts", preload_values: [:comments], limit_value: 5),
      joins: FakeRelation.new(sql: "SELECT id FROM posts", joins_values: [:comments], limit_value: 5),
      left_joins: FakeRelation.new(sql: "SELECT id FROM posts", left_outer_joins_values: [:comments], limit_value: 5),
      cte_with: FakeRelation.new(sql: "WITH x AS (SELECT 1) SELECT id FROM posts", with_values: [{ x: true }], limit_value: 5),
      lock: FakeRelation.new(sql: "SELECT id FROM posts FOR UPDATE", lock_value: true, limit_value: 5),
      having: FakeRelation.new(sql: "SELECT id FROM posts HAVING 1=1", having_clause: FakeClause.new(false, nil), limit_value: 5),
      annotate: FakeRelation.new(sql: "/* hi */ SELECT id FROM posts", annotate_values: ["hi"], limit_value: 5),
      raw_order: FakeRelation.new(sql: "SELECT id FROM posts ORDER BY id DESC", order_values: ["id DESC"], limit_value: 5),
      missing_order: FakeRelation.new(sql: "SELECT id FROM posts", order_values: [], limit_value: 5),
      missing_limit: FakeRelation.new(sql: "SELECT id FROM posts", limit_value: nil),
      over_limit: FakeRelation.new(sql: "SELECT id FROM posts LIMIT 99", limit_value: 99),
      negative_offset: FakeRelation.new(sql: "SELECT id FROM posts", limit_value: 5, offset_value: -1),
      disallowed_table: FakeRelation.new(
        sql: "SELECT id FROM secrets",
        model: Struct.new(:table_name).new("secrets"),
        limit_value: 5
      )
    }

    bad_cases.each do |label, rel|
      assert_raise(SQLQL::Adapters::Rails::Reader::UnsupportedRelationError, "expected rejection for #{label}") do
        reader.fetch(rel)
      end
    end

    assert_empty server.requests
  end

  # --- fetch over real HTTP (QUERY, POST, why, min_lsn, BigDecimal, instantiate) ---

  def test_fetch_sends_query_method_with_dynamic_token_and_why_json_envelope
    server = start_server(require_why: true)
    token_calls = 0
    reader = SQLQL::Adapters::Rails::Reader.new(
      url: server.url,
      token: -> { token_calls += 1; "tenant1" },
      verify_utc: true
    )

    rel = FakeRelation.new(sql: 'SELECT "posts"."id", "posts"."title" FROM "posts" ORDER BY "posts"."id" ASC LIMIT 5', limit_value: 5)
    rows = reader.fetch(rel, why: "管理画面ダッシュボード表示", min_lsn: "0/16B3748", request_id: "req-1")

    assert_equal [{ "id" => 1, "title" => "O'Brien" }], rows
    assert_equal 2, token_calls # 1 for lazy UTC probe + 1 for fetch
    assert_equal 2, server.requests.length

    fetch_req = server.requests[1]
    assert_equal "QUERY", fetch_req[:method]
    assert_equal "application/json; charset=utf-8", fetch_req[:headers]["content-type"]
    assert_equal "Bearer tenant1", fetch_req[:headers]["authorization"]
    assert_equal "0/16B3748", fetch_req[:headers]["x-sqlql-min-lsn"]
    assert_equal "req-1", fetch_req[:headers]["x-request-id"]
    body = JSON.parse(fetch_req[:body])
    assert_equal rel.to_sql, body["sql"]
    assert_equal "管理画面ダッシュボード表示", body["why"]
    assert_equal ["0/16B3748"], @seen_min_lsns

    # Second fetch reuses cached UTC verification without re-probing.
    reader.fetch(rel, why: "2回目")
    assert_equal 3, server.requests.length
  end

  def test_fetch_supports_post_method_and_raw_sql_without_why
    server = start_server(require_why: false)
    reader = SQLQL::Adapters::Rails::Reader.new(
      url: server.url,
      method: "POST",
      token: "tenant1",
      verify_utc: false
    )

    rel = FakeRelation.new(sql: 'SELECT "posts"."id", "posts"."title" FROM "posts"')
    assert_equal [{ "id" => 1, "title" => "O'Brien" }], reader.fetch(rel)

    req = server.requests.first
    assert_equal "POST", req[:method]
    assert_equal "application/sql", req[:headers]["content-type"]
    assert_equal rel.to_sql, req[:body]
  end

  def test_fetch_parses_decimals_with_decimal_class_and_instantiates_readonly_models
    # Use a raw Rack app returning high-precision JSON numeric directly so we
    # verify the client's decimal_class parsing without float loss.
    raw_app = lambda do |_env|
      [200, { "content-type" => "application/json; charset=utf-8", "x-request-id" => "req-dec" },
       ['[{"id":1,"score":9999999999999999.99,"title":"hi"}]']]
    end
    server = start_raw_server(raw_app)
    decimal_cls = defined?(::BigDecimal) ? ::BigDecimal : Data.define(:raw)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, verify_utc: false, decimal_class: decimal_cls)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id", "posts"."score", "posts"."title" FROM "posts"')

    rows = reader.fetch(rel)
    assert_instance_of decimal_cls, rows[0]["score"]
    expected = defined?(::BigDecimal) ? BigDecimal("9999999999999999.99") : decimal_cls.new("9999999999999999.99")
    assert_equal expected, rows[0]["score"]

    records = reader.fetch(rel, instantiate: true)
    assert_instance_of FakeRecord, records[0]
    assert_true records[0].readonly?
    assert_equal expected, records[0].attributes["score"]
  end

  # --- UTC timezone detection ---------------------------------------------

  def test_verify_utc_rejects_non_utc_and_dst_sessions
    @utc_response = [{
      "winter_utc" => false,
      "summer_utc" => false,
      "winter_sample" => "2026-01-01T00:00:00+09:00",
      "summer_sample" => "2026-07-01T00:00:00+09:00"
    }]
    server = start_server
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: true)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"')

    err = assert_raise(SQLQL::Adapters::Rails::Reader::TimezoneMismatchError) { reader.fetch(rel) }
    assert_include err.message, "+09:00"
    assert_include err.message, "ALTER ROLE"

    # DST zone (e.g. Europe/London: UTC in winter, +01:00 in summer) must also fail.
    @utc_response = [{
      "winter_utc" => true,
      "summer_utc" => false,
      "winter_sample" => "2026-01-01T00:00:00+00:00",
      "summer_sample" => "2026-07-01T00:00:00+01:00"
    }]
    assert_raise(SQLQL::Adapters::Rails::Reader::TimezoneMismatchError) { reader.verify_utc! }
  end

  # --- HTTP error preservation without SQL leakage ------------------------

  def test_http_errors_preserve_status_and_request_id_without_leaking_sql_literals
    server = start_server
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, verify_utc: false)
    secret_literal = "TOP_SECRET_VALUE_999"
    rel = FakeRelation.new(sql: %(SELECT "posts"."id", "posts"."secret" FROM "posts" WHERE "posts"."title" = '#{secret_literal}'))

    err401 = assert_raise(SQLQL::Adapters::Rails::Reader::AuthenticationError) do
      reader.fetch(rel, token: "bad", request_id: "req-401")
    end
    assert_equal 401, err401.status
    assert_equal "req-401", err401.request_id
    assert_not_include err401.message, secret_literal

    err403 = assert_raise(SQLQL::Adapters::Rails::Reader::AuthorizationError) do
      reader.fetch(rel, token: "tenant1", request_id: "req-403")
    end
    assert_equal 403, err403.status
    assert_equal "req-403", err403.request_id
    assert_match(/posts\.secret/, err403.error_message)
    assert_not_include err403.message, secret_literal
  end

  # --- subscribe over real HTTP SSE: split chunks, break, cancel, reconnect ---

  def test_subscribe_streams_split_sse_chunks_and_cleans_up_on_break
    server = start_server(chunk_size: 5, sse_max_events: nil)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id", "posts"."title" FROM "posts" ORDER BY "posts"."id" ASC')

    received = []
    Timeout.timeout(5) do
      reader.subscribe(rel) do |rows, event|
        received << [event.type, rows]
        if received.size == 1
          @rows << { "id" => 2, "title" => "日本語タイトル" }
          @manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "posts", operation: :insert))
        elsif received.size == 2
          break
        end
      end
    end

    assert_equal [:snapshot, [{ "id" => 1, "title" => "O'Brien" }]], received[0]
    assert_equal [:update, [{ "id" => 1, "title" => "O'Brien" }, { "id" => 2, "title" => "日本語タイトル" }]], received[1]

    wait_until { @manager.subscription_count == 0 }
    assert_equal 0, @manager.subscription_count
  end

  def test_subscribe_can_be_cancelled_from_another_thread
    server = start_server(sse_max_events: nil)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id", "posts"."title" FROM "posts"')

    cancel = SQLQL::Adapters::Rails::Reader::Cancellation.new
    got_snapshot = Queue.new

    sub_thread = Thread.new do
      reader.subscribe(rel, cancel: cancel) do |rows|
        got_snapshot << rows
      end
    end

    Timeout.timeout(5) { assert_equal [{ "id" => 1, "title" => "O'Brien" }], got_snapshot.pop }
    assert_equal 1, @manager.subscription_count

    cancel.cancel!
    Timeout.timeout(5) { sub_thread.join }

    wait_until { @manager.subscription_count == 0 }
    assert_equal 0, @manager.subscription_count
  end

  def test_subscribe_reconnects_with_fresh_snapshot_after_server_disconnect
    # Drop the first SSE connection right after delivering its snapshot, then
    # let the reconnected stream stay open until max_events: 2 is reached.
    server = start_server(drop_after_events: ->(n) { n == 1 ? 1 : nil }, sse_max_events: nil)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id", "posts"."title" FROM "posts"')

    events = []
    Timeout.timeout(5) do
      reader.subscribe(rel, reconnect: true, max_reconnects: 2, reconnect_delay: 0.02, max_events: 2) do |rows, event|
        events << [event.type, rows.length]
        @rows << { "id" => 2, "title" => "after-drop" } if events.size == 1
      end
    end

    assert_equal [[:snapshot, 1], [:snapshot, 2]], events
    assert_equal 2, server.requests.length
    wait_until { @manager.subscription_count == 0 }
  end

  def test_exceptions_from_the_block_propagate_without_reconnecting
    server = start_server(sse_max_events: nil)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"')

    [IOError.new("block"), Errno::ENOENT.new("block"), ArgumentError.new("block")].each do |error|
      calls = 0
      raised = assert_raise(error.class) do
        Timeout.timeout(5) do
          reader.subscribe(rel, reconnect: true, reconnect_delay: 0.01) do |_rows|
            calls += 1
            raise error
          end
        end
      end
      assert_same error, raised
      assert_equal 1, calls
    end
    assert_equal 3, server.requests.length
    wait_until { @manager.subscription_count == 0 }
    assert_equal 0, @manager.subscription_count
  end

  def test_cancel_while_connecting_stops_before_the_request
    server = start_server(sse_max_events: nil)
    cancel = SQLQL::Adapters::Rails::Reader::Cancellation.new
    # The token is resolved after the initial check and before the connection
    # is made, when there is nothing to close yet.
    token = lambda do
      cancel.cancel!
      "tenant1"
    end
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: token, verify_utc: false)

    delivered = Timeout.timeout(5) do
      reader.subscribe(FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"'), cancel: cancel, reconnect: true) { |_rows| flunk }
    end
    assert_equal 0, delivered
  end

  def test_cancel_between_connecting_and_sending_does_not_revive_the_connection
    server = start_server(sse_max_events: nil)
    # Answers "not cancelled" to the check made right after connecting, and
    # cancels at that very moment.
    cancel = Class.new(SQLQL::Adapters::Rails::Reader::Cancellation) do
      def cancelled?
        @checks = @checks.to_i + 1
        return super unless @checks == 2

        cancel!
        false
      end
    end.new
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)

    delivered = Timeout.timeout(5) do
      reader.subscribe(FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"'), cancel: cancel, reconnect: true) { |_rows| flunk }
    end
    assert_equal 0, delivered
  end

  def test_event_cut_off_by_a_disconnect_is_discarded_and_reconnects
    server = TCPServer.new("127.0.0.1", 0)
    complete = "event: snapshot\ndata: {\"rows\":[{\"id\":1}]}\n\n"
    # Cut inside the JSON, and cut after the data line but before the blank line.
    bodies = [
      "#{complete}event: update\ndata: {\"rows\":[{\"i",
      "#{complete}event: update\ndata: {\"rows\":[{\"id\":2}]}\n",
      complete
    ]
    connections = 0
    thread = Thread.new do
      bodies.each do |body|
        socket = server.accept
        connections += 1
        length = 0
        while (line = socket.gets) && line != "\r\n"
          length = line[/\d+/].to_i if line.downcase.start_with?("content-length:")
        end
        socket.read(length)
        socket.write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n#{body}")
        socket.close
      end
    end
    reader = SQLQL::Adapters::Rails::Reader.new(url: "http://127.0.0.1:#{server.addr[1]}/sqlql", verify_utc: false)

    events = []
    Timeout.timeout(5) do
      reader.subscribe(FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"'), reconnect: true, reconnect_delay: 0.01, max_events: 3) do |rows, event|
        events << [event.type, rows]
      end
    end

    assert_equal [[:snapshot, [{ "id" => 1 }]]] * 3, events
    assert_equal 3, connections
  ensure
    thread&.kill
    server&.close
  end

  def test_max_reconnects_bounds_a_server_that_drops_after_every_snapshot
    server = start_server(drop_after_events: 1, sse_max_events: nil)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"')

    calls = 0
    Timeout.timeout(5) do
      assert_raise(SQLQL::Adapters::Rails::Reader::TransportError) do
        reader.subscribe(rel, reconnect: true, max_reconnects: 3, reconnect_delay: 0.01) { |_rows| calls += 1 }
      end
    end
    assert_equal 4, calls

    # A stream that stayed up long enough starts the count over.
    calls = 0
    Timeout.timeout(5) do
      reader.subscribe(rel, reconnect: true, max_reconnects: 3, reconnect_delay: 0.01, reconnect_reset_after: 0, max_events: 6) { |_rows| calls += 1 }
    end
    assert_equal 6, calls
  end

  def test_subscribe_requires_event_stream_content_type
    # A 200 response with application/json instead of text/event-stream must fail with ProtocolError.
    raw_app = lambda do |_env|
      [200, { "content-type" => "application/json; charset=utf-8" }, ['[{"id":1}]']]
    end
    server = start_raw_server(raw_app)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", verify_utc: false)
    rel = FakeRelation.new(sql: 'SELECT "posts"."id" FROM "posts"')

    assert_raise(SQLQL::Adapters::Rails::Reader::ProtocolError) do
      reader.subscribe(rel) { |_rows| nil }
    end

    # When Rack::App has no live_query_manager, EMIT CHANGES fails SQL parsing with 400 QueryError.
    no_live_server = start_server(with_live_manager: false)
    no_live_reader = SQLQL::Adapters::Rails::Reader.new(url: no_live_server.url, token: "tenant1", verify_utc: false)
    err = assert_raise(SQLQL::Adapters::Rails::Reader::QueryError) do
      no_live_reader.subscribe(rel) { |_rows| nil }
    end
    assert_equal 400, err.status
  end

  def test_rack_app_can_be_required_standalone_with_authenticator
    lib_dir = File.expand_path("../../lib", __dir__)
    script = <<~RUBY
      require "rack"
      require "sqlql/adapters/pg_query/parser"
      require "sqlql/adapters/rack/app"
      schema = SQLQL::Core::Schema.new(tables: [SQLQL::Core::TableConfig.new(name: :posts, columns: %w[id])])
      exec = Object.new
      exec.define_singleton_method(:execute) { |_sql| [{ "id" => 1 }] }
      engine = SQLQL::Core::Engine.new(schema: schema, parser: SQLQL::Adapters::PgQuery::Parser.new, executor: exec)
      app = SQLQL::Adapters::Rack::App.new(engine: engine, authenticator: ->(_t) { { context: {}, role: "support" } })
      status, _, _ = app.call(Rack::MockRequest.env_for("/sqlql", method: "QUERY", "CONTENT_TYPE" => "application/sql", "HTTP_AUTHORIZATION" => "Bearer tok", input: "SELECT id FROM posts"))
      raise "unexpected status \#{status}" unless status == 200
    RUBY
    _, err, st = Open3.capture3(RbConfig.ruby, "-I#{lib_dir}", "-e", script)
    assert_true st.success?, err
  end

  private

  def start_server(require_why: false, chunk_size: nil, drop_after_events: nil, sse_max_events: 2, with_live_manager: true)
    test_case = self
    executor = Object.new
    executor.define_singleton_method(:execute) do |sql|
      if sql.include?("winter_utc")
        test_case.instance_variable_get(:@utc_response).map(&:dup)
      else
        test_case.instance_variable_get(:@rows).map(&:dup)
      end
    end
    executor.define_singleton_method(:with_min_lsn) do |lsn, &blk|
      test_case.instance_variable_get(:@seen_min_lsns) << lsn
      blk.call
    end

    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :posts,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :title, label: :public),
            SQLQL::Core::ColumnSpec.new(name: :secret, label: :pii)
          ]
        )
      ],
      label_policy: SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
    )
    audit_logger = Object.new
    audit_logger.define_singleton_method(:record) { |ev| test_case.instance_variable_get(:@audit_events) << ev }

    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor,
      require_why: require_why,
      audit_logger: audit_logger
    )
    @manager = with_live_manager ? SQLQL::Core::LiveQueryManager.new(engine: engine) : nil
    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      authenticator: ->(tok) { tok == "tenant1" ? { context: { tenant_id: 1 }, role: "support", actor: "u1" } : nil },
      live_query_manager: @manager,
      sse_max_events: sse_max_events,
      executor: executor
    )
    start_raw_server(app, chunk_size: chunk_size, drop_after_events: drop_after_events)
  end

  def start_raw_server(app, chunk_size: nil, drop_after_events: nil)
    server = MiniRackHttpServer.new(app, chunk_size: chunk_size, drop_after_events: drop_after_events)
    @servers << server
    server
  end

  def wait_until(timeout: 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep(0.01)
    end
  end
end
