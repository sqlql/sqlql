# frozen_string_literal: true

require_relative "../test_helper"
require "fileutils"
require "open3"
require "pg"
require "tmpdir"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/pg/executor"
require "sqlql/adapters/pg/migrator"
require "sqlql/adapters/pg/command_syncer"
require "sqlql/adapters/cdc/broker"
require "sqlql/adapters/cdc/pg_notify"

class PostgresIntegrationTest < Test::Unit::TestCase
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

      @tmp_dir = Dir.mktmpdir("sqlql-pg-int-")
      @data_dir = File.join(@tmp_dir, "data")
      @sock_dir = File.join(@tmp_dir, "sock")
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

      pg_executor = SQLQL::Adapters::Pg::Executor.new(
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
      live_manager = SQLQL::Core::LiveQueryManager.new(engine: engine)
      broker.subscribe { |ev| live_manager.handle_change(ev) }
      notifier = SQLQL::Adapters::CDC::PgNotify.new(connection: listen_conn, channel: "sqlql_changes", broker: broker)
      notifier.ensure_listening!

      t1_updates = []
      t2_updates = []
      live_manager.subscribe(
        SQLQL::Core::QueryRequest.new(sql: "SELECT id, status FROM orders ORDER BY id EMIT CHANGES", context: { tenant_id: 1 }, role: "support")
      ) { |u| t1_updates << u }
      live_manager.subscribe(
        SQLQL::Core::QueryRequest.new(sql: "SELECT id, status FROM orders ORDER BY id EMIT CHANGES", context: { tenant_id: 2 }, role: "support")
      ) { |u| t2_updates << u }

      assert_equal(1, t1_updates.length)
      assert_equal(1, t2_updates.length)

      # Real INSERT into tenant 1 fires real PostgreSQL trigger -> NOTIFY -> LiveQueryManager
      @super_conn.exec("INSERT INTO public.orders (id, tenant_id, status) VALUES (11, 1, 'pending')")
      event = notifier.listen_once(timeout: 2.0)

      assert_not_nil(event)
      assert_equal("orders", event.table)
      assert_equal(:insert, event.operation)
      assert_equal("11", event.record_id)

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
end
