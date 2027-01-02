# frozen_string_literal: true

require_relative "../test_helper"
require "fileutils"
require "json"
require "open3"
require "pg"
require "stringio"
require "tmpdir"
require "sqlql/cli/app"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/pg/executor"
require "sqlql/adapters/pg/migrator"
require "sqlql/adapters/pg/command_syncer"
require "sqlql/adapters/cdc/broker"
require "sqlql/adapters/cdc/pg_notify"
require "sqlql/adapters/rack/app"
require "sqlql/adapters/arrow"
require "rack"

class PostgresIntegrationTest < Test::Unit::TestCase
  class CountingExecutor < SQLQL::Adapters::Pg::Executor
    attr_reader :reads

    def execute(sql, min_lsn: nil)
      @reads = (@reads || 0) + 1
      super
    end
  end

  class << self
    def find_pg_bin(name)
      candidates = [
        "/opt/homebrew/opt/postgresql@18/bin/#{name}",
        "/opt/homebrew/opt/postgresql@17/bin/#{name}",
        "/opt/homebrew/opt/postgresql@16/bin/#{name}",
        "/opt/homebrew/bin/#{name}",
        "/usr/local/bin/#{name}"
      ]
      found = candidates.find { |p| File.executable?(p) }
      return found if found

      out, st = Open3.capture2("which", name)
      st.success? ? out.strip : nil
    end

    def pg_available?
      return false if ENV["SQLQL_SKIP_PG_INTEGRATION"] == "1"

      !find_pg_bin("initdb").nil? && !find_pg_bin("pg_ctl").nil?
    end

    def startup
      return unless pg_available?

      @tmp_dir = Dir.mktmpdir("sqp-", "/tmp")
      @data_dir = File.join(@tmp_dir, "d")
      @sock_dir = File.join(@tmp_dir, "s")
      @log_file = File.join(@tmp_dir, "postgres.log")
      FileUtils.mkdir_p(@sock_dir)

      initdb = find_pg_bin("initdb")
      pg_ctl = find_pg_bin("pg_ctl")

      _, err, st = Open3.capture3(initdb, "-D", @data_dir, "-U", "sqlql_super", "--auth=trust", "--no-locale", "-E", "UTF8")
      raise "initdb failed: #{err}" unless st.success?

      opts = "-c listen_addresses='' -c unix_socket_directories='#{@sock_dir}' -c fsync=off -c synchronous_commit=off"
      _, err, st = Open3.capture3(pg_ctl, "-D", @data_dir, "-l", @log_file, "-o", opts, "start")
      raise "pg_ctl start failed: #{err}\n#{File.read(@log_file) if File.exist?(@log_file)}" unless st.success?

      super_conn = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "postgres")
      super_conn.exec("CREATE DATABASE sqlql_test")
      super_conn.close

      @db_conn = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "sqlql_test")
      @db_conn.exec(<<~SQL)
        CREATE ROLE sqlql_writer NOLOGIN;
        CREATE ROLE sqlql_reader LOGIN;
        CREATE ROLE sqlql_app LOGIN IN ROLE sqlql_reader;
        CREATE SCHEMA app;
        GRANT USAGE ON SCHEMA public, app TO sqlql_reader, sqlql_app, sqlql_writer;
      SQL
    end

    def shutdown
      @db_conn&.close
      if @data_dir && Dir.exist?(@data_dir)
        pg_ctl = find_pg_bin("pg_ctl")
        Open3.capture3(pg_ctl, "-D", @data_dir, "-m", "immediate", "stop") if pg_ctl
      end
      FileUtils.rm_rf(@tmp_dir) if @tmp_dir && Dir.exist?(@tmp_dir)
    end

    attr_reader :sock_dir, :db_conn
  end

  def setup
    omit("Local PostgreSQL initdb/pg_ctl not available") unless self.class.pg_available?
    @sock_dir = self.class.sock_dir
    @super_conn = self.class.db_conn
  end

  def test_full_end_to_end_migrator_command_dsl_cte_sandbox_and_pg_notify_live_query
    Dir.mktmpdir("sqlql-e2e-") do |dir|
      mig_dir = File.join(dir, "migrations")
      FileUtils.mkdir_p(mig_dir)

      # 1. Forward-only Migrator (transactional DDL + -- sqlql:no-transaction CONCURRENTLY index)
      File.write(File.join(mig_dir, "202612090001_create_tables.sql"), <<~SQL)
        CREATE TABLE public.users (
          id bigserial PRIMARY KEY,
          tenant_id bigint NOT NULL,
          name text NOT NULL,
          email text NOT NULL
        );

        CREATE TABLE public.orders (
          id bigserial PRIMARY KEY,
          tenant_id bigint NOT NULL,
          status text NOT NULL DEFAULT 'pending',
          cancel_reason text,
          cancelled_by bigint
        );

        GRANT SELECT ON public.users, public.orders TO sqlql_reader;
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.users, public.orders TO sqlql_writer;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sqlql_writer;
      SQL

      File.write(File.join(mig_dir, "202612090002_idx_orders_tenant.sql"), <<~SQL)
        -- sqlql:no-transaction
        CREATE INDEX CONCURRENTLY idx_orders_tenant ON public.orders (tenant_id);
      SQL

      migrator = SQLQL::Adapters::Pg::Migrator.new(connection: @super_conn, migrations_dir: mig_dir)
      mig_result = migrator.migrate
      assert_equal(%w[202612090001 202612090002], mig_result.applied.map { |m| m.version })
      assert_true(migrator.verify_checksums!)

      @super_conn.exec(<<~SQL)
        INSERT INTO public.users (id, tenant_id, name, email) VALUES
          (1, 1, 'Alice', 'alice@secret.test'),
          (2, 2, 'Bob', 'bob@secret.test');
        INSERT INTO public.orders (id, tenant_id, status) VALUES
          (10, 1, 'pending'),
          (20, 2, 'pending');
      SQL

      # 2. CommandDSL + CommandSyncer (`db sync`) with real SECURITY DEFINER & role separation
      cancel_cmd = SQLQL::Core::CommandDSL.define(:cancel_order) do |c|
        c.description "Cancel a pending order"
        c.schema "app"
        c.allowed_roles %w[support admin]
        order_id = c.arg :order_id, :bigint
        reason = c.arg :reason, :text, required: false
        actor_id = c.ctx :user_id, :bigint
        cur_status = c.var :cur_status, :text

        c.select_into cur_status, "SELECT status FROM public.orders WHERE id = #{order_id} FOR UPDATE"
        c.guard "#{cur_status} IS NOT NULL", error: "order not found", errcode: "P0002"
        c.guard "#{cur_status} = #{c.lit('pending')}", error: "already cancelled", errcode: "P0003"

        c.update :orders do |u|
          u.set({ status: c.lit("cancelled"), cancel_reason: reason, cancelled_by: actor_id })
          u.where "id = #{order_id}"
        end

        c.returns :jsonb
        c.return_expr "jsonb_build_object('order_id', #{order_id}, 'status', 'cancelled', 'by', #{actor_id})"
      end

      stale_cmd = SQLQL::Core::CommandDSL.define(:temporary_helper) do |c|
        c.schema "app"
        c.returns :text
        c.return_expr "'temp'"
      end

      syncer = SQLQL::Adapters::Pg::CommandSyncer.new(
        connection: @super_conn,
        owner: "sqlql_writer",
        app_role: "sqlql_app"
      )
      syncer.sync([cancel_cmd, stale_cmd])

      # Prune stale_cmd and confirm it is dropped from pg_proc
      prune_plan = syncer.sync([cancel_cmd], prune: true)
      assert_equal(['"app"."cmd_temporary_helper"()'], prune_plan.pruned_signatures)
      remaining = @super_conn.exec("SELECT proname FROM pg_proc WHERE proname = 'cmd_temporary_helper'").ntuples
      assert_equal(0, remaining)

      # 3. Verify sqlql_app CANNOT directly UPDATE public.orders, ONLY call SECURITY DEFINER command!
      reader_conn = PG.connect(host: @sock_dir, user: "sqlql_reader", dbname: "sqlql_test")
      app_conn = PG.connect(host: @sock_dir, user: "sqlql_app", dbname: "sqlql_test")

      assert_raise(PG::InsufficientPrivilege) do
        app_conn.exec("UPDATE public.orders SET status = 'hacked' WHERE id = 10")
      end

      pg_executor = CountingExecutor.new(
        read_connection: reader_conn,
        write_connection: app_conn,
        statement_timeout_ms: 2000
      )

      label_policy = SQLQL::Core::LabelPolicy.new(roles: { support: :internal, admin: :pii })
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
          ),
          SQLQL::Core::TableConfig.new(
            name: :orders,
            columns: [
              SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
              SQLQL::Core::ColumnSpec.new(name: :tenant_id, label: :public, type: "bigint"),
              SQLQL::Core::ColumnSpec.new(name: :status, label: :public, type: "text"),
              SQLQL::Core::ColumnSpec.new(name: :cancel_reason, label: :internal, type: "text")
            ],
            policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
          )
        ],
        label_policy: label_policy
      )

      registry = SQLQL::Core::CommandRegistry.new(commands: [cancel_cmd.to_command_spec])
      engine = SQLQL::Core::Engine.new(
        schema: schema,
        parser: SQLQL::Adapters::PgQuery::Parser.new,
        executor: pg_executor,
        command_registry: registry
      )

      # 4. CTE Sandbox + Row Policy + LabelAuth on real PostgreSQL
      q_support = engine.execute_query(
        SQLQL::Core::QueryRequest.new(sql: "SELECT * FROM users", context: { tenant_id: 1 }, role: "support")
      )
      assert_equal(200, q_support.status)
      assert_equal([{ "id" => 1, "tenant_id" => 1, "name" => "Alice" }], q_support.rows)

      # Empty result set returns [] (not nil from JSON_AGG)
      q_empty = engine.execute_query(
        SQLQL::Core::QueryRequest.new(sql: "SELECT id FROM users WHERE id = 9999", context: { tenant_id: 1 }, role: "support")
      )
      assert_equal(200, q_empty.status)
      assert_equal([], q_empty.rows)

      # PII column rejected with 403
      q_pii = engine.execute_query(
        SQLQL::Core::QueryRequest.new(sql: "SELECT email FROM users", context: { tenant_id: 1 }, role: "support")
      )
      assert_equal(403, q_pii.status)

      # 5. Execute SECURITY DEFINER command via sqlql_app + P0002/P0003 domain error passthrough!
      cmd_ok = engine.execute_command(
        SQLQL::Core::CommandRequest.new(
          name: "cancel_order",
          args: { "order_id" => 10, "reason" => "buyer cancelled" },
          context: { user_id: 77, tenant_id: 1 },
          role: "support",
          request_id: "req-e2e-1"
        )
      )
      assert_equal(200, cmd_ok.status)
      row_json = JSON.parse(cmd_ok.result.first["cmd_cancel_order"])
      assert_equal({ "order_id" => 10, "status" => "cancelled", "by" => 77 }, row_json)

      # Second cancellation hits P0003 guard -> returns 400 "already cancelled" (NOT 500!)
      cmd_dup = engine.execute_command(
        SQLQL::Core::CommandRequest.new(
          name: "cancel_order",
          args: { "order_id" => 10 },
          context: { user_id: 77, tenant_id: 1 },
          role: "support"
        )
      )
      assert_equal(400, cmd_dup.status)
      assert_equal("already cancelled", cmd_dup.error)

      # Nonexistent order hits P0002 guard -> returns 400 "order not found"
      cmd_missing = engine.execute_command(
        SQLQL::Core::CommandRequest.new(
          name: "cancel_order",
          args: { "order_id" => 99999 },
          context: { user_id: 77, tenant_id: 1 },
          role: "support"
        )
      )
      assert_equal(400, cmd_missing.status)
      assert_equal("order not found", cmd_missing.error)

      # 6. Real PostgreSQL LISTEN/NOTIFY CDC + LiveQueryManager!
      @super_conn.exec(SQLQL::Adapters::CDC::PgNotify.trigger_sql(table: :orders, schema: "public", channel: "sqlql_changes"))

      listen_conn = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "sqlql_test")
      broker = SQLQL::Adapters::CDC::InMemoryBroker.new
      live_sql = "SELECT id, status FROM orders ORDER BY id EMIT CHANGES"
      live_manager = SQLQL::Core::LiveQueryManager.new(engine: engine, shared_queries: [live_sql])
      broker.subscribe { |ev| live_manager.handle_change(ev) }
      notifier = SQLQL::Adapters::CDC::PgNotify.new(connection: listen_conn, channel: "sqlql_changes", broker: broker)
      notifier.ensure_listening!

      t1_updates = []
      t2_updates = []
      live_manager.subscribe(
        SQLQL::Core::QueryRequest.new(sql: live_sql, context: { tenant_id: 1 }, role: "support")
      ) { |u| t1_updates << u }
      live_manager.subscribe(
        SQLQL::Core::QueryRequest.new(sql: live_sql, context: { tenant_id: 2 }, role: "support")
      ) { |u| t2_updates << u }

      assert_equal(1, t1_updates.length)
      assert_equal(1, t2_updates.length)

      peers = []
      199.times do |i|
        live_manager.subscribe(
          SQLQL::Core::QueryRequest.new(sql: live_sql, context: { tenant_id: 1 }, role: "support", request_id: "peer-#{i}")
        ) { |u| peers << u if u.event_type == :update }
      end
      before = pg_executor.reads

      # Real INSERT into tenant 1 fires real PostgreSQL trigger -> NOTIFY -> LiveQueryManager
      @super_conn.exec("INSERT INTO public.orders (id, tenant_id, status) VALUES (11, 1, 'pending')")
      event = notifier.listen_once(timeout: 2.0)

      assert_not_nil(event)
      assert_equal("orders", event.table)
      assert_equal(:insert, event.operation)
      assert_equal("11", event.record_id)

      assert_equal(2, pg_executor.reads - before, "one read per tenant for 201 subscriptions")
      assert_equal(199, peers.size)
      assert_true(peers.all? { |u| u.rows == t1_updates.last.rows })

      # ONLY tenant 1 received the real-time update; tenant 2 stayed isolated!
      assert_equal(2, t1_updates.length)
      assert_equal(:update, t1_updates.last.event_type)
      assert_equal([10, 11], t1_updates.last.rows.map { |r| r["id"] })
      assert_equal(1, t2_updates.length)

      # 7. Real statement_timeout enforcement
      timeout_executor = SQLQL::Adapters::Pg::Executor.new(
        read_connection: reader_conn,
        statement_timeout_ms: 50
      )
      terr = assert_raise(SQLQL::Core::ExecutionError) do
        timeout_executor.execute("SELECT JSON_AGG(t) FROM (SELECT pg_sleep(1)) t")
      end
      assert_equal("query timed out", terr.message)
    ensure
      reader_conn&.close
      app_conn&.close
      listen_conn&.close
    end
  end

  def test_scaffolded_app_end_to_end_with_roles_commands_rack_and_plpgsql_returning_into
    admin_conn = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "postgres")
    admin_conn.exec("DROP DATABASE IF EXISTS demo_blog_e2e")
    admin_conn.exec("CREATE DATABASE demo_blog_e2e")
    admin_conn.close

    demo_super = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "demo_blog_e2e")

    Dir.mktmpdir("sqlql-new-e2e-") do |dir|
      # 1. Scaffold via `sqlql new demo_blog`
      out = StringIO.new
      err = StringIO.new
      code = SQLQL::CLI::App.new(stdout: out, stderr: err).run(["new", "demo_blog", "--dir=#{dir}"])
      assert_equal(0, code, err.string)

      app_root = File.join(dir, "demo_blog")

      # 2. Apply generated 00_roles.sql in fresh DB
      demo_super.exec(File.read(File.join(app_root, "db/init/00_roles.sql")))

      # 3. Run `sqlql db migrate` + `--dump-schema` (and verify PG 18 \restrict is normalized)
      super_url = "postgres://sqlql_super@/demo_blog_e2e?host=#{@sock_dir}"
      schema_dump_path = File.join(app_root, "db/schema.sql")
      mig_out = StringIO.new
      mig_err = StringIO.new
      mig_code = SQLQL::CLI::App.new(stdout: mig_out, stderr: mig_err).run([
        "db", "migrate",
        "--dir=#{File.join(app_root, 'db/migrations')}",
        "--url=#{super_url}",
        "--dump-schema=#{schema_dump_path}"
      ])
      assert_equal(0, mig_code, "#{mig_out.string}\n#{mig_err.string}")
      assert_true(File.exist?(schema_dump_path))
      dumped = File.read(schema_dump_path)
      assert_includes(dumped, "CREATE TABLE public.posts")
      assert_not_includes(dumped, "\\restrict")
      assert_not_includes(dumped, "\\unrestrict")

      # 4. Run `sqlql db sync` with real sqlql_writer owner & sqlql_app grantee
      sync_out = StringIO.new
      sync_err = StringIO.new
      sync_code = SQLQL::CLI::App.new(stdout: sync_out, stderr: sync_err).run([
        "db", "sync",
        "--commands=#{File.join(app_root, 'db/commands')}",
        "--url=#{super_url}",
        "--owner=sqlql_writer",
        "--app-role=sqlql_app",
        "--prune"
      ])
      assert_equal(0, sync_code, "#{sync_out.string}\n#{sync_err.string}")
      assert_includes(sync_out.string, 'synced  "app"."cmd_create_post"(text, boolean, bigint)')

      # 5. Seed one public and one private post
      demo_super.exec(<<~SQL)
        INSERT INTO public.posts (user_id, title, is_public) VALUES
          (1, 'Hello Public', true),
          (1, 'Private Draft', false);
      SQL

      # 6. Boot the ACTUAL generated app.rb in a clean Ruby subprocess and exercise HTTP Query + create_post Command
      lib_dir = File.expand_path("../../lib", __dir__)
      env = {
        "SQLQL_READ_URL" => "postgres://sqlql_reader@/demo_blog_e2e?host=#{@sock_dir}",
        "SQLQL_WRITE_URL" => "postgres://sqlql_app@/demo_blog_e2e?host=#{@sock_dir}",
        "SQLQL_DEV_TOKEN" => "dev-secret-token"
      }
      probe_script = <<~RUBY
        require "json"
        require "stringio"
        require_relative #{File.join(app_root, 'app.rb').inspect}

        def post(path, body, headers = {})
          env = {
            "REQUEST_METHOD" => "POST",
            "PATH_INFO" => path,
            "CONTENT_TYPE" => "application/json",
            "rack.input" => StringIO.new(JSON.generate(body))
          }.merge(headers)
          st, hdrs, chunks = APP.call(env)
          [st, hdrs, JSON.parse(chunks.join)]
        end

        anon_q = post("/sqlql", { "sql" => "SELECT title FROM posts ORDER BY id" })
        anon_cmd = post("/sqlql/commands/create_post", { "args" => { "title" => "Denied" } })
        member_cmd = post(
          "/sqlql/commands/create_post",
          { "args" => { "title" => "Created Via Command", "is_public" => false } },
          { "HTTP_AUTHORIZATION" => "Bearer dev-secret-token" }
        )
        lsn = member_cmd[1]["x-sqlql-lsn"]
        member_q = post(
          "/sqlql",
          { "sql" => "SELECT title, is_public FROM posts ORDER BY id" },
          { "HTTP_AUTHORIZATION" => "Bearer dev-secret-token", "HTTP_X_SQLQL_MIN_LSN" => lsn.to_s }
        )

        puts JSON.generate({
          anon_q_status: anon_q[0],
          anon_q_titles: anon_q[2].map { |r| r["title"] },
          anon_cmd_status: anon_cmd[0],
          member_cmd_status: member_cmd[0],
          member_cmd_lsn: lsn,
          member_cmd_result: member_cmd[2]["result"],
          member_q_status: member_q[0],
          member_q_titles: member_q[2].map { |r| r["title"] }
        })
      RUBY

      stdout, stderr, status = Open3.capture3(env, RbConfig.ruby, "-I#{lib_dir}", "-e", probe_script)
      assert_true(status.success?, "app.rb probe failed:\nSTDOUT: #{stdout}\nSTDERR: #{stderr}")

      data = JSON.parse(stdout)
      assert_equal(200, data["anon_q_status"])
      assert_equal(["Hello Public"], data["anon_q_titles"])
      assert_equal(403, data["anon_cmd_status"])
      assert_equal(200, data["member_cmd_status"])
      assert_match(%r{\A[0-9A-Fa-f]+/[0-9A-Fa-f]+\z}, data["member_cmd_lsn"])
      created_payload = JSON.parse(data["member_cmd_result"].first["cmd_create_post"])
      assert_equal("Created Via Command", created_payload["title"])
      assert_equal(200, data["member_q_status"])
      assert_equal(["Hello Public", "Private Draft", "Created Via Command"], data["member_q_titles"])

      # 7. Also verify PL/pgSQL `returning_into` works end-to-end on real PostgreSQL
      plpgsql_cmd = SQLQL::Core::CommandDSL.define(:create_post_plpgsql) do |c|
        c.schema "app"
        c.returns :jsonb
        title = c.arg :title, :text
        user_id = c.ctx :user_id, :bigint
        created = c.var :created, :jsonb

        c.guard "length(trim(#{title})) > 0", error: "title must not be blank", errcode: "P0001"
        c.insert_into :posts do |i|
          i.values({ user_id: user_id, title: title, is_public: "true" })
          i.returning_into "jsonb_build_object('id', id, 'title', title)", created
        end
        c.return_expr created
      end

      syncer = SQLQL::Adapters::Pg::CommandSyncer.new(connection: demo_super, owner: "sqlql_writer", app_role: "sqlql_app")
      syncer.sync([plpgsql_cmd], prune: false)

      app_conn = PG.connect(host: @sock_dir, user: "sqlql_app", dbname: "demo_blog_e2e")
      begin
        res = app_conn.exec_params('SELECT * FROM "app"."cmd_create_post_plpgsql"($1, $2)', ["PLpgSQL Post", 1])
        parsed = JSON.parse(res.first["cmd_create_post_plpgsql"])
        assert_equal("PLpgSQL Post", parsed["title"])
      ensure
        app_conn.close
      end
    end
  ensure
    demo_super&.close
    cleanup = PG.connect(host: @sock_dir, user: "sqlql_super", dbname: "postgres")
    cleanup.exec("DROP DATABASE IF EXISTS demo_blog_e2e")
    cleanup.close
  end

  def test_arrow_file_preserves_postgres_special_values_and_unregistered_oid
    conn = PG.connect(host: @sock_dir, user: "sqlql_reader", dbname: "sqlql_test")
    executor = SQLQL::Adapters::Pg::Executor.new(read_connection: conn)
    table = executor.execute_tabular(<<~SQL)
      SELECT 'infinity'::date AS d, '24:00:00'::time AS t,
             '0001-01-01 00:00:00 BC'::timestamp AS ancient,
             '294276-12-31 00:00:00'::timestamp AS distant,
             ARRAY[1,2] AS ids, point(1,2) AS location
    SQL
    arrow = SQLQL::Adapters::Arrow
    result = arrow.decode_file(arrow.encode_file(table))
    assert_equal(["infinity"], result.column("d"))
    assert_equal(["24:00:00"], result.column("t"))
    assert_equal([-62_167_219_200_000_000], result.column("ancient"))
    assert_equal(["294276-12-31 00:00:00"], result.column("distant"))
    assert_equal(["{1,2}"], result.column("ids"))
    assert_equal("int4[]", result.schema.fields[4].metadata["sqlql.pg_type"])
    assert_equal(["(1,2)"], result.column("location"))
    assert_equal("600", result.schema.fields[5].metadata["sqlql.pg_oid"])
  ensure
    conn&.close
  end

  def test_arrow_ipc_stream_and_file_end_to_end_against_real_postgresql
    @super_conn.exec(<<~SQL)
      DROP TABLE IF EXISTS public.arrow_metrics;
      CREATE TABLE public.arrow_metrics (
        id bigint PRIMARY KEY,
        tenant_id bigint NOT NULL,
        active boolean,
        s_val smallint,
        i_val integer,
        f4 real,
        f8 double precision,
        price numeric(10, 2),
        exact_num numeric,
        label text,
        raw_bytes bytea,
        recorded_on date,
        recorded_at time,
        naive_ts timestamp,
        utc_ts timestamptz,
        ext_id uuid,
        meta jsonb,
        secret_note text
      );
      GRANT SELECT ON public.arrow_metrics TO sqlql_reader;
      INSERT INTO public.arrow_metrics VALUES
        (
          1, 1, true, -7, 42, 1.5, 3.141592653589793, 199.95, 12345678901234567890.12345,
          'alpha-日本語', '\\xdeadbeef', '2026-12-29', '12:34:56.123456',
          '2026-12-29 10:15:30.123456', '2026-12-29 10:15:30.123456+00',
          '550e8400-e29b-41d4-a716-446655440000', '{"env":"prod"}', 'top-secret'
        ),
        (
          2, 1, false, NULL, NULL, 'NaN', '-Infinity', -0.05, NULL,
          NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'hidden'
        ),
        (
          3, 2, true, 1, 2, 0.0, 0.0, 1.00, 1,
          'other-tenant', '\\x00', '2026-01-01', '00:00:00',
          '2026-01-01 00:00:00', '2026-01-01 00:00:00+00',
          '00000000-0000-0000-0000-000000000000', '{}', 'other-secret'
        );
    SQL

    reader_conn = PG.connect(host: @sock_dir, user: "sqlql_reader", dbname: "sqlql_test")
    pg_executor = SQLQL::Adapters::Pg::Executor.new(read_connection: reader_conn, statement_timeout_ms: 2000)

    label_policy = SQLQL::Core::LabelPolicy.new(roles: { analyst: :internal, admin: :pii })
    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :arrow_metrics,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :tenant_id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :active, label: :public, type: "boolean"),
            SQLQL::Core::ColumnSpec.new(name: :s_val, label: :public, type: "smallint"),
            SQLQL::Core::ColumnSpec.new(name: :i_val, label: :public, type: "integer"),
            SQLQL::Core::ColumnSpec.new(name: :f4, label: :public, type: "real"),
            SQLQL::Core::ColumnSpec.new(name: :f8, label: :public, type: "double precision"),
            SQLQL::Core::ColumnSpec.new(name: :price, label: :public, type: "numeric(10,2)"),
            SQLQL::Core::ColumnSpec.new(name: :exact_num, label: :public, type: "numeric"),
            SQLQL::Core::ColumnSpec.new(name: :label, label: :public, type: "text"),
            SQLQL::Core::ColumnSpec.new(name: :raw_bytes, label: :public, type: "bytea"),
            SQLQL::Core::ColumnSpec.new(name: :recorded_on, label: :public, type: "date"),
            SQLQL::Core::ColumnSpec.new(name: :recorded_at, label: :public, type: "time"),
            SQLQL::Core::ColumnSpec.new(name: :naive_ts, label: :public, type: "timestamp"),
            SQLQL::Core::ColumnSpec.new(name: :utc_ts, label: :public, type: "timestamptz"),
            SQLQL::Core::ColumnSpec.new(name: :ext_id, label: :public, type: "uuid"),
            SQLQL::Core::ColumnSpec.new(name: :meta, label: :public, type: "jsonb"),
            SQLQL::Core::ColumnSpec.new(name: :secret_note, label: :pii, type: "text")
          ],
          policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
        )
      ],
      label_policy: label_policy
    )

    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: pg_executor,
      max_rows: 100
    )
    auth = ->(_tok) { { context: { tenant_id: 1 }, role: "analyst", actor: "duckdb:1" } }
    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      executor: pg_executor,
      authenticator: auth,
      arrow: true,
      arrow_batch_size: 1
    )
    mock = Rack::MockRequest.new(app)

    # 1. Arrow IPC Stream over HTTP QUERY with user CTE (verifies sandbox CTE + user CTE nesting)
    stream_res = mock.request(
      "QUERY",
      "/sqlql",
      "CONTENT_TYPE" => "application/sql",
      "HTTP_AUTHORIZATION" => "Bearer tok",
      "HTTP_ACCEPT" => SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE,
      input: "WITH scoped AS (SELECT * FROM arrow_metrics) SELECT * FROM scoped ORDER BY id"
    )
    assert_equal(200, stream_res.status, stream_res.body)
    assert_equal(SQLQL::Adapters::Arrow::STREAM_MEDIA_TYPE, stream_res.headers["content-type"])

    decoded = SQLQL::Adapters::Arrow.decode_stream(stream_res.body)
    assert_equal(2, decoded.row_count)
    assert_equal(2, decoded.batches.length)
    assert_not_includes(decoded.schema.field_names, "secret_note")
    assert_equal([1, 2], decoded.column("id"))
    assert_equal([true, false], decoded.column("active"))
    assert_equal([-7, nil], decoded.column("s_val"))
    assert_equal([42, nil], decoded.column("i_val"))
    assert_equal(["199.95", "-0.05"], decoded.column("price"))
    assert_equal(["12345678901234567890.12345", nil], decoded.column("exact_num"))
    assert_equal(["alpha-日本語", nil], decoded.column("label"))
    assert_equal(["\xDE\xAD\xBE\xEF".b, nil], decoded.column("raw_bytes"))
    assert_equal([Date.new(2026, 12, 29), nil], decoded.column("recorded_on"))
    assert_equal(["550e8400-e29b-41d4-a716-446655440000", nil], decoded.column("ext_id"))
    assert_equal(SQLQL::Adapters::Arrow::Types.decimal128(10, 2), decoded.schema.fields[7].type)

    # 2. Arrow IPC File with 0 rows preserves exact PG runtime schema
    empty_res = mock.post(
      "/sqlql?format=arrow-file",
      "HTTP_AUTHORIZATION" => "Bearer tok",
      input: "SELECT id, price, utc_ts FROM arrow_metrics WHERE id = 9999"
    )
    assert_equal(200, empty_res.status)
    assert_equal(SQLQL::Adapters::Arrow::FILE_MEDIA_TYPE, empty_res.headers["content-type"])
    empty_decoded = SQLQL::Adapters::Arrow.decode_file(empty_res.body)
    assert_equal(0, empty_decoded.row_count)
    assert_equal(%w[id price utc_ts], empty_decoded.schema.field_names)
    assert_equal(SQLQL::Adapters::Arrow::Types::INT64, empty_decoded.schema.fields[0].type)
    assert_equal(SQLQL::Adapters::Arrow::Types.decimal128(10, 2), empty_decoded.schema.fields[1].type)
    assert_equal(SQLQL::Adapters::Arrow::Types::TIMESTAMP_US_UTC, empty_decoded.schema.fields[2].type)

    # 3. PII column blocked with 403 JSON error even when Arrow is requested
    pii_res = mock.post(
      "/sqlql?format=arrow",
      "HTTP_AUTHORIZATION" => "Bearer tok",
      input: "SELECT secret_note FROM arrow_metrics"
    )
    assert_equal(403, pii_res.status)
    assert_equal("application/json; charset=utf-8", pii_res.headers["content-type"])
  ensure
    reader_conn&.close
    @super_conn&.exec("DROP TABLE IF EXISTS public.arrow_metrics")
  end
end
