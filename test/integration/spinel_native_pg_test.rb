# frozen_string_literal: true

require_relative "../test_helper"
require "fileutils"
require "json"
require "open3"
require "pg"
require "pg_query"
require "tmpdir"
require "sqlql/adapters/spinel_ffi/libpg_query"

class SpinelNativePgTest < Test::Unit::TestCase
  def find_bin(name, extra_dirs = [])
    candidates = extra_dirs.map { |d| File.join(d, name) } + [
      File.expand_path("~/.local/bin/#{name}"),
      "/opt/homebrew/opt/postgresql@18/bin/#{name}",
      "/opt/homebrew/bin/#{name}",
      "/usr/local/bin/#{name}"
    ]
    found = candidates.find { |p| File.executable?(p) }
    return found if found

    out, st = Open3.capture2("which", name)
    st.success? ? out.strip : nil
  end

  def test_spinel_ffi_ast_translator_handles_real_pg_query_json_asts
    parser = SQLQL::Adapters::SpinelFFI::LibpgQueryParser.new(
      parse_json_fn: ->(sql) { PgQuery.parse(sql).tree.to_json }
    )
    validator = SQLQL::Core::Validator.new(allowed_tables: %w[users posts], parser: parser)

    ok = validator.validate("SELECT u.id FROM users u JOIN posts p ON p.user_id = u.id")
    assert_true(ok.valid?)
    assert_equal(%w[users posts], ok.referenced_tables)

    decoy = validator.validate("WITH users AS (SELECT * FROM secrets) SELECT * FROM users")
    assert_false(decoy.valid?)
    assert_match(/table not allowed: secrets/, decoy.error)

    mutation_cte = validator.validate("WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d")
    assert_false(mutation_cte.valid?)
  end

  def test_spinel_native_binary_executes_sqlql_core_against_real_postgresql_via_libpq_ffi
    spinel_bin = find_bin("spinel")
    initdb = find_bin("initdb")
    pg_ctl = find_bin("pg_ctl")
    if ENV["SQLQL_SKIP_PG_INTEGRATION"] == "1" || spinel_bin.nil? || initdb.nil? || pg_ctl.nil?
      omit("Requires spinel, initdb, and pg_ctl")
    end

    Dir.mktmpdir("sq-", "/tmp") do |dir|
      data_dir = File.join(dir, "d")
      sock_dir = File.join(dir, "s")
      log_file = File.join(dir, "pg.log")
      native_bin = File.join(dir, "sqlql_native_smoke")
      FileUtils.mkdir_p(sock_dir)

      # 1. Compile Spinel native binary linked with libpq
      entry = File.expand_path("../../script/spinel_native_pg_smoke.rb", __dir__)
      _, err, st = Open3.capture3(spinel_bin, entry, "-o", native_bin)
      assert_true(st.success?, "spinel compile failed: #{err}")
      assert_true(File.executable?(native_bin))

      # 2. Boot ephemeral PostgreSQL 18 cluster
      _, err, st = Open3.capture3(initdb, "-D", data_dir, "-U", "sqlql_super", "--auth=trust", "--no-locale", "-E", "UTF8")
      assert_true(st.success?, "initdb failed: #{err}")

      opts = "-c listen_addresses='' -c unix_socket_directories='#{sock_dir}' -c fsync=off -c synchronous_commit=off"
      _, err, st = Open3.capture3(pg_ctl, "-D", data_dir, "-l", log_file, "-o", opts, "start")
      log_tail = File.exist?(log_file) ? File.read(log_file) : ""
      assert_true(st.success?, "pg_ctl start failed: #{err}\n#{log_tail}")

      begin
        conn = PG.connect(host: sock_dir, user: "sqlql_super", dbname: "postgres")
        conn.exec(<<~SQL)
          CREATE TABLE public.users (
            id bigserial PRIMARY KEY,
            tenant_id bigint NOT NULL,
            name text NOT NULL,
            email text NOT NULL
          );
          INSERT INTO public.users (id, tenant_id, name, email) VALUES
            (1, 1, 'Alice', 'alice@pii.test'),
            (2, 2, 'Bob', 'bob@pii.test');
        SQL
        conn.close

        # 3. Execute the standalone Spinel native binary against real PostgreSQL!
        conninfo = "host=#{sock_dir} user=sqlql_super dbname=postgres"
        stdout, stderr, status = Open3.capture3(native_bin, conninfo)
        assert_true(status.success?, "native binary failed: #{stderr}")

        result = JSON.parse(stdout)
        assert_equal(200, result["ok_status"])
        assert_equal([{ "id" => 1, "tenant_id" => 1, "name" => "Alice" }], result["rows"])
        assert_equal(403, result["denied_status"])
      ensure
        Open3.capture3(pg_ctl, "-D", data_dir, "-m", "immediate", "stop")
      end
    end
  end
end
