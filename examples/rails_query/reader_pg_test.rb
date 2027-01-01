# frozen_string_literal: true

# End-to-end verification of SQLQL::Adapters::Rails::Reader (`fetch` and
# `subscribe`) against real Active Record (PostgreSQL adapter), real PostgreSQL
# (throwaway initdb cluster in /tmp), a real local HTTP/1.1 streaming server,
# and real `pg_notify` CDC triggers.
#
#   ruby -Ilib examples/rails_query/reader_pg_test.rb

require "test/unit"
require "active_record"
require "bigdecimal"
require "fileutils"
require "json"
require "open3"
require "pg"
require "rack"
require "socket"
require "stringio"
require "timeout"
require "tmpdir"
require "sqlql/adapters/cdc/broker"
require "sqlql/adapters/cdc/pg_notify"
require "sqlql/adapters/pg/executor"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"
require "sqlql/adapters/rails/reader"

class RailsReaderPgTest < Test::Unit::TestCase
  class MiniHttpServer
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
      socket.write("HTTP/1.1 #{status} OK\r\n")
      resp_headers.each do |k, v|
        next if k.downcase == "content-length" || k.downcase == "transfer-encoding"

        socket.write("#{k}: #{v}\r\n")
      end
      socket.write("Transfer-Encoding: chunked\r\n")
      socket.write("Connection: close\r\n\r\n")
      socket.flush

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
  end

  class Record < ActiveRecord::Base
    self.abstract_class = true
  end

  class Comment < Record
    self.table_name = "comments"
  end

  class Post < Record
    self.table_name = "posts"
    has_many :comments, class_name: "RailsReaderPgTest::Comment"
  end

  TOKENS = {
    "tenant1" => { context: { tenant_id: 1 }, role: "support", actor: "u1" },
    "tenant2" => { context: { tenant_id: 2 }, role: "support", actor: "u2" }
  }.freeze

  class << self
    attr_reader :sock_dir, :super_conn

    def find_pg_bin(name)
      candidates = %w[18 17 16].map { |v| "/opt/homebrew/opt/postgresql@#{v}/bin/#{name}" }
      found = candidates.find { |p| File.executable?(p) }
      return found if found

      out, st = Open3.capture2("which", name)
      st.success? ? out.strip : nil
    end

    def pg_available?
      !find_pg_bin("initdb").nil? && !find_pg_bin("pg_ctl").nil?
    end

    def startup
      return unless pg_available?

      @tmp_dir = Dir.mktmpdir("sqrr-", "/tmp")
      @data_dir = File.join(@tmp_dir, "d")
      @sock_dir = File.join(@tmp_dir, "s")
      FileUtils.mkdir_p(@sock_dir)
      run!(find_pg_bin("initdb"), "-D", @data_dir, "-U", "sqlql_super", "--auth=trust", "--no-locale", "-E", "UTF8")
      opts = "-c listen_addresses='' -c unix_socket_directories='#{@sock_dir}' -c fsync=off -c timezone=Asia/Tokyo"
      run!(find_pg_bin("pg_ctl"), "-D", @data_dir, "-l", File.join(@tmp_dir, "postgres.log"), "-o", opts, "-w", "start")

      @super_conn = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "postgres")
      @super_conn.exec(<<~SQL)
        CREATE ROLE sqlql_reader_tokyo LOGIN;
        CREATE ROLE sqlql_reader_london LOGIN;
        ALTER ROLE sqlql_reader_london SET timezone = 'Europe/London';
        CREATE ROLE sqlql_reader_utc LOGIN;
        ALTER ROLE sqlql_reader_utc SET timezone = 'UTC';

        CREATE TABLE posts (
          id bigint PRIMARY KEY,
          tenant_id bigint NOT NULL,
          title text NOT NULL,
          secret text,
          published boolean NOT NULL DEFAULT false,
          score numeric(18,2),
          meta jsonb,
          published_at timestamptz,
          created_on date
        );
        CREATE TABLE comments (
          id bigint PRIMARY KEY,
          tenant_id bigint NOT NULL,
          post_id bigint NOT NULL,
          body text
        );
        INSERT INTO posts VALUES
          (1, 1, 'O''Brien', 's1', true, 12.50, '{"a":1}', '2026-12-01 01:00:00+00', '2026-12-01'),
          (2, 1, 'second', 's2', false, NULL, NULL, NULL, NULL),
          (3, 2, 'O''Brien', 's3', true, 1.00, '{}', '2026-12-02 00:00:00+00', '2026-12-02'),
          (4, 1, 'boundary', 's4', false, NULL, NULL, '2026-11-30 20:00:00+00', NULL);
        INSERT INTO comments VALUES (1, 1, 1, 'c1'), (2, 2, 3, 'c2');
        GRANT SELECT ON posts, comments TO sqlql_reader_tokyo, sqlql_reader_london, sqlql_reader_utc;
      SQL
      @super_conn.exec(SQLQL::Adapters::CDC::PgNotify.trigger_sql(table: "posts"))

      Record.establish_connection(adapter: "postgresql", host: @sock_dir, username: "sqlql_super", database: "postgres")
    end

    def shutdown
      Record.connection_handler.clear_all_connections! if @sock_dir
      @super_conn&.close
      Open3.capture3(find_pg_bin("pg_ctl"), "-D", @data_dir, "-m", "immediate", "stop") if @data_dir
      FileUtils.rm_rf(@tmp_dir) if @tmp_dir
    end

    def run!(*cmd)
      _, err, st = Open3.capture3(*cmd)
      raise "#{File.basename(cmd.first)} failed: #{err}" unless st.success?
    end
  end

  def setup
    omit("Local PostgreSQL initdb/pg_ctl not available") unless self.class.pg_available?
    @conns = []
    @servers = []
    @audit_events = []
    @cdc_threads = []
    @cdc_listeners = []
  end

  def teardown
    @cdc_listeners.each(&:stop)
    @cdc_threads.each { |t| t.join(2) }
    @servers.each(&:stop)
    @conns.each { |c| c.close unless c.finished? }
    self.class.super_conn&.exec("DELETE FROM posts WHERE id >= 10")
  end

  def test_fetch_single_table_active_record_relations_over_http
    server, _manager = start_stack(role_name: "sqlql_reader_utc", require_why: true)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1", why: "dashboard read")

    base = Post.order(:id)
    {
      base.select(:id, :title).where(title: "O'Brien").limit(5) => [{ "id" => 1, "title" => "O'Brien" }],
      base.select(:id).where(id: [1, 2, 3]) => [{ "id" => 1 }, { "id" => 2 }],
      base.select(:id).where(id: 1..2) => [{ "id" => 1 }, { "id" => 2 }],
      base.select(:id).where(id: 1...2) => [{ "id" => 1 }],
      base.select(:id).where(score: nil) => [{ "id" => 2 }, { "id" => 4 }],
      base.select(:id).where.not(title: "second").or(Post.where(published: true)) => [{ "id" => 1 }, { "id" => 4 }],
      base.select(:id).offset(1).limit(1) => [{ "id" => 2 }],
      Post.distinct.select(:published).order(:published) => [{ "published" => false }, { "published" => true }],
      base.select(:id).where(id: []) => [],
      Post.none.select(:id) => []
    }.each do |relation, expected|
      assert_equal expected, reader.fetch(relation), relation.to_sql
    end

    # Tenant isolation & POST method fallback
    post_reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, method: "POST", why: "tenant check")
    scope = Post.select(:id, :title).where(title: "O'Brien").order(:id)
    assert_equal [{ "id" => 1, "title" => "O'Brien" }], post_reader.fetch(scope, token: "tenant1")
    assert_equal [{ "id" => 3, "title" => "O'Brien" }], post_reader.fetch(scope, token: "tenant2")
    assert_equal [], post_reader.fetch(Post.select(:id).where(tenant_id: 2), token: "tenant1")

    assert_true @audit_events.any? { |ev| ev.why == "dashboard read" }
  end

  def test_utc_verification_catches_non_utc_and_dst_roles_and_matches_with_utc_role
    scope = Post.where(tenant_id: 1, published_at: Time.utc(2026, 12, 1)..).select(:id).order(:id)
    assert_equal [1], scope.map(&:id)

    # Server default (Asia/Tokyo) fails fast instead of returning extra row id=4.
    tokyo_server, = start_stack(role_name: "sqlql_reader_tokyo")
    tokyo_reader = SQLQL::Adapters::Rails::Reader.new(url: tokyo_server.url, token: "tenant1")
    err = assert_raise(SQLQL::Adapters::Rails::Reader::TimezoneMismatchError) { tokyo_reader.fetch(scope) }
    assert_include err.message, "+09:00"

    # DST role (Europe/London: UTC in winter, +01:00 in summer) also fails fast.
    london_server, = start_stack(role_name: "sqlql_reader_london")
    london_reader = SQLQL::Adapters::Rails::Reader.new(url: london_server.url, token: "tenant1")
    err_dst = assert_raise(SQLQL::Adapters::Rails::Reader::TimezoneMismatchError) { london_reader.verify_utc! }
    assert_include err_dst.message, "+01:00"

    # Role configured with ALTER ROLE ... SET timezone = 'UTC' passes and matches Active Record.
    utc_server, = start_stack(role_name: "sqlql_reader_utc")
    utc_reader = SQLQL::Adapters::Rails::Reader.new(url: utc_server.url, token: "tenant1")
    assert_equal [{ "id" => 1 }], utc_reader.fetch(scope)
  end

  def test_client_guardrails_reject_unsupported_active_record_relations_before_dispatch
    server, = start_stack(role_name: "sqlql_reader_utc")
    reader = SQLQL::Adapters::Rails::Reader.new(
      url: server.url,
      token: "tenant1",
      allowed_models: [Post],
      max_limit: 50,
      require_order: true
    )

    rejected = {
      implicit_star: Post.where(id: 1).order(:id).limit(5),
      explicit_star: Post.select("*").order(:id).limit(5),
      select_fragment: Post.select("id, pg_sleep(0)").order(:id).limit(5),
      select_arel_count: Post.select(Arel.star.count).order(:id).limit(5),
      eager_load: Post.eager_load(:comments).select(:id).order(:id).limit(5),
      includes: Post.includes(:comments).select(:id).order(:id).limit(5),
      preload: Post.preload(:comments).select(:id).order(:id).limit(5),
      joins: Post.joins(:comments).select(:id).order(:id).limit(5),
      left_joins: Post.left_outer_joins(:comments).select(:id).order(:id).limit(5),
      custom_from: Post.from("other_posts").select(:id).order(:id).limit(5),
      lock: Post.lock.select(:id).order(:id).limit(5),
      where_fragment: Post.where("title LIKE ?", "O'%").select(:id).order(:id).limit(5),
      where_arel_sql: Post.where(Arel.sql("1 = 1")).select(:id).order(:id).limit(5),
      where_or_fragment: Post.where(published: true).or(Post.where("1 = 1")).select(:id).order(:id).limit(5),
      none_with_fragment: Post.none.where("pg_sleep(0) IS NULL").select(:id).order(:id).limit(5),
      where_subquery: Post.where(id: Comment.select(:post_id)).select(:id).order(:id).limit(5),
      where_other_table_hash: Post.where(comments: { body: "c1" }).select(:id).order(:id).limit(5),
      order_string: Post.select(:id).order("id DESC").limit(5),
      order_arel_sql: Post.select(:id).order(Arel.sql("id DESC")).limit(5),
      having: Post.group(:published).having("count(*) > 0").select(:published).order(:published).limit(5),
      with_cte: Post.with(recent: Post.where(published: true)).select(:id).order(:id).limit(5),
      annotate: Post.annotate("note").select(:id).order(:id).limit(5),
      missing_order: Post.select(:id).limit(5),
      missing_limit: Post.select(:id).order(:id),
      over_limit: Post.select(:id).order(:id).limit(51),
      disallowed_model: Comment.select(:id).order(:id).limit(5)
    }

    rejected.each do |name, relation|
      assert_raise(SQLQL::Adapters::Rails::Reader::UnsupportedRelationError, "expected rejection for #{name}") do
        reader.fetch(relation)
      end
    end

    assert_empty server.requests

    # Server-enforced 401 and 403 still preserve status & request_id cleanly.
    open_reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, verify_utc: false)
    err401 = assert_raise(SQLQL::Adapters::Rails::Reader::AuthenticationError) do
      open_reader.fetch(Post.select(:id), token: "unknown", request_id: "pg-401")
    end
    assert_equal [401, "pg-401"], [err401.status, err401.request_id]

    err403 = assert_raise(SQLQL::Adapters::Rails::Reader::AuthorizationError) do
      open_reader.fetch(Post.select(:id, :secret), token: "tenant1", request_id: "pg-403")
    end
    assert_equal [403, "pg-403"], [err403.status, err403.request_id]
    assert_match(/posts\.secret/, err403.error_message)
  end

  def test_fetch_returns_hashes_by_default_and_readonly_typed_records_when_instantiated
    server, = start_stack(role_name: "sqlql_reader_utc")
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1")

    scope = Post.select(:id, :title, :score, :meta, :published_at, :created_on).where(id: 1)

    rows = reader.fetch(scope)
    row = rows.fetch(0)
    assert_instance_of BigDecimal, row["score"]
    assert_equal BigDecimal("12.5"), row["score"]
    assert_equal({ "a" => 1 }, row["meta"])
    assert_equal "2026-12-01T01:00:00+00:00", row["published_at"]
    assert_equal "2026-12-01", row["created_on"]

    records = reader.fetch(scope, instantiate: true)
    post = records.fetch(0)
    assert_instance_of Post, post
    assert_true post.readonly?
    assert_equal BigDecimal("12.5"), post.score
    assert_equal({ "a" => 1 }, post.meta)
    assert_equal Time.utc(2026, 12, 1, 1), post.published_at
    assert_equal Date.new(2026, 12, 1), post.created_on
    assert_raise(ActiveRecord::ReadOnlyRecord) { post.update!(title: "forbidden") }
    assert_raise(ActiveModel::MissingAttributeError) { post.secret }
  end

  def test_subscribe_streams_pg_notify_cdc_updates_over_real_http_with_tenant_isolation
    server, manager = start_stack(role_name: "sqlql_reader_utc", chunk_size: 7, sse_max_events: nil)
    start_pg_notify_cdc(manager)

    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1")
    scope = Post.select(:id, :title).where(published: true).order(:id)

    received = []
    Timeout.timeout(5) do
      reader.subscribe(scope, instantiate: true) do |records, event|
        assert_true records.all? { |r| r.is_a?(Post) && r.readonly? }
        received << [event.type, records.map { |r| [r.id, r.title] }]

        if received.size == 1
          # Real PostgreSQL INSERT triggers pg_notify -> InMemoryBroker -> LiveQueryManager -> SSE.
          self.class.super_conn.exec(
            "INSERT INTO posts (id, tenant_id, title, published) VALUES " \
            "(10, 1, '日本語ライブ', true), (11, 2, 'other tenant', true)"
          )
        elsif received.size == 2
          break
        end
      end
    end

    assert_equal [
      [:snapshot, [[1, "O'Brien"]]],
      [:update, [[1, "O'Brien"], [10, "日本語ライブ"]]]
    ], received

    wait_until { manager.subscription_count == 0 }
    assert_equal 0, manager.subscription_count
  end

  def test_subscribe_supports_cross_thread_cancel_and_reconnect_with_fresh_snapshot
    # 1. Cross-thread cancellation cleans up the PostgreSQL-backed subscription.
    server, manager = start_stack(role_name: "sqlql_reader_utc", sse_max_events: nil)
    reader = SQLQL::Adapters::Rails::Reader.new(url: server.url, token: "tenant1")
    scope = Post.select(:id, :title).where(published: true).order(:id)

    cancel = SQLQL::Adapters::Rails::Reader::Cancellation.new
    first_seen = Queue.new
    thread = Thread.new do
      reader.subscribe(scope, cancel: cancel) { |rows| first_seen << rows }
    end

    Timeout.timeout(5) { assert_equal [{ "id" => 1, "title" => "O'Brien" }], first_seen.pop }
    assert_equal 1, manager.subscription_count
    cancel.cancel!
    Timeout.timeout(5) { thread.join }
    wait_until { manager.subscription_count == 0 }
    assert_equal 0, manager.subscription_count

    # 2. Reconnect after server-side disconnect receives a fresh snapshot with new PG rows.
    #    Drop request #2 (request #1 is the lazy UTC probe) after its initial snapshot.
    drop_server, drop_manager = start_stack(
      role_name: "sqlql_reader_utc",
      drop_after_events: ->(n) { n == 2 ? 1 : nil },
      sse_max_events: nil
    )
    reconn_reader = SQLQL::Adapters::Rails::Reader.new(url: drop_server.url, token: "tenant1")

    events = []
    Timeout.timeout(5) do
      reconn_reader.subscribe(scope, reconnect: true, max_reconnects: 2, reconnect_delay: 0.02, max_events: 2) do |rows, event|
        events << [event.type, rows.map { |r| r["id"] }]
        if events.size == 1
          self.class.super_conn.exec("INSERT INTO posts (id, tenant_id, title, published) VALUES (12, 1, 'after-drop', true)")
        end
      end
    end

    assert_equal [[:snapshot, [1]], [:snapshot, [1, 12]]], events
    wait_until { drop_manager.subscription_count == 0 }
  end

  private

  def start_stack(role_name:, require_why: false, chunk_size: nil, drop_after_events: nil, sse_max_events: 2)
    conn = PG.connect(host: self.class.sock_dir, user: role_name, dbname: "postgres")
    @conns << conn

    column = ->(name, label = :public) { SQLQL::Core::ColumnSpec.new(name: name, label: label) }
    tenant = ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(name: :posts, policy: tenant, columns: [
          column[:id], column[:tenant_id], column[:title], column[:secret, :pii], column[:published],
          column[:score], column[:meta], column[:published_at], column[:created_on]
        ]),
        SQLQL::Core::TableConfig.new(name: :comments, policy: tenant, columns: [
          column[:id], column[:tenant_id], column[:post_id], column[:body]
        ])
      ],
      label_policy: SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
    )

    audit_events = @audit_events
    audit_logger = Object.new
    audit_logger.define_singleton_method(:record) { |ev| audit_events << ev }

    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: SQLQL::Adapters::Pg::Executor.new(read_connection: conn),
      require_why: require_why,
      audit_logger: audit_logger
    )
    manager = SQLQL::Core::LiveQueryManager.new(engine: engine)
    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      authenticator: ->(token) { TOKENS[token] },
      live_query_manager: manager,
      sse_max_events: sse_max_events
    )
    server = MiniHttpServer.new(app, chunk_size: chunk_size, drop_after_events: drop_after_events)
    @servers << server
    [server, manager]
  end

  def start_pg_notify_cdc(manager)
    cdc_conn = PG.connect(host: self.class.sock_dir, user: "sqlql_super", dbname: "postgres")
    @conns << cdc_conn
    broker = SQLQL::Adapters::CDC::InMemoryBroker.new
    broker.subscribe { |event| manager.handle_change(event) }
    listener = SQLQL::Adapters::CDC::PgNotify.new(connection: cdc_conn, broker: broker)
    listener.ensure_listening!
    @cdc_listeners << listener
    @cdc_threads << Thread.new { listener.start(timeout: 0.05) }
  end

  def wait_until(timeout: 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      sleep(0.01)
    end
  end
end
