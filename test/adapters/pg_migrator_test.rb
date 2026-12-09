# frozen_string_literal: true

require_relative "../test_helper"
require "tmpdir"
require "fileutils"
require "sqlql/adapters/pg/migrator"

class PgMigratorTest < Test::Unit::TestCase
  class FakeMigratorConnection
    attr_reader :events, :applied_rows

    def initialize(applied_rows: [])
      @applied_rows = applied_rows.dup
      @events = []
    end

    def transaction
      @events << :begin
      res = yield self
      @events << :commit
      res
    end

    def exec(sql)
      @events << [:exec, sql]
      if sql.include?("SELECT version, filename, checksum FROM")
        @applied_rows
      else
        []
      end
    end

    def exec_params(sql, params)
      @events << [:exec_params, sql, params]
      if sql.include?("INSERT INTO")
        @applied_rows << { "version" => params[0], "filename" => params[1], "checksum" => params[2] }
      end
      []
    end
  end

  def test_applies_forward_only_sql_migrations_with_transaction_and_no_transaction_directive
    Dir.mktmpdir do |dir|
      File.write(
        File.join(dir, "202612040001_create_users.sql"),
        "CREATE TABLE users (id bigserial PRIMARY KEY, name text NOT NULL);\n"
      )
      File.write(
        File.join(dir, "202612040002_add_users_name_idx.sql"),
        "-- sqlql:no-transaction\nCREATE INDEX CONCURRENTLY idx_users_name ON users (name);\n"
      )

      conn = FakeMigratorConnection.new
      migrator = SQLQL::Adapters::Pg::Migrator.new(connection: conn, migrations_dir: dir)

      assert_equal(2, migrator.pending.length)
      assert_true(migrator.pending[0].transactional?)
      assert_false(migrator.pending[1].transactional?)

      result = migrator.migrate
      assert_equal(%w[202612040001 202612040002], result.applied.map { |m| m.version })
      assert_empty(migrator.pending)

      # First migration ran inside BEGIN..COMMIT
      tx_idx = conn.events.index { |e| e.is_a?(Array) && e[0] == :exec && e[1].include?("CREATE TABLE users") }
      assert_equal(:begin, conn.events[tx_idx - 1])

      # Second migration (-- sqlql:no-transaction) ran outside transaction
      no_tx_idx = conn.events.index { |e| e.is_a?(Array) && e[0] == :exec && e[1].include?("CREATE INDEX CONCURRENTLY") }
      assert_not_equal(:begin, conn.events[no_tx_idx - 1])
    end
  end

  def test_detects_checksum_mismatch_on_tampered_applied_migration
    Dir.mktmpdir do |dir|
      path = File.join(dir, "202612040001_create_users.sql")
      File.write(path, "CREATE TABLE users (id bigserial PRIMARY KEY);\n")

      conn = FakeMigratorConnection.new
      migrator = SQLQL::Adapters::Pg::Migrator.new(connection: conn, migrations_dir: dir)
      migrator.migrate

      # Tamper with already-applied migration
      File.write(path, "CREATE TABLE users (id bigserial PRIMARY KEY, hacked text);\n")

      assert_raise(SQLQL::Adapters::Pg::Migrator::ChecksumMismatchError) do
        migrator.migrate
      end
    end
  end

  def test_dry_run_and_dump_schema
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "202612040001_init.sql"), "CREATE TABLE posts (id bigint);\n")
      conn = FakeMigratorConnection.new
      migrator = SQLQL::Adapters::Pg::Migrator.new(connection: conn, migrations_dir: dir)

      dry = migrator.migrate(dry_run: true)
      assert_true(dry.dry_run?)
      assert_equal(["202612040001"], dry.applied.map { |m| m.version })
      assert_equal(1, migrator.pending.length)

      schema_out = File.join(dir, "schema.sql")
      captured_cmd = nil
      migrator.dump_schema(
        output_path: schema_out,
        database_url: "postgres://localhost/app",
        runner: lambda do |cmd|
          captured_cmd = cmd
          "CREATE TABLE public.posts (id bigint);\n"
        end
      )
      assert_equal(["pg_dump", "--schema-only", "--no-owner", "--no-privileges", "postgres://localhost/app"], captured_cmd)
      assert_equal("CREATE TABLE public.posts (id bigint);\n", File.read(schema_out))
    end
  end

  def test_dump_schema_normalizes_pg18_restrict_tokens_by_default
    Dir.mktmpdir do |dir|
      conn = FakeMigratorConnection.new
      migrator = SQLQL::Adapters::Pg::Migrator.new(connection: conn, migrations_dir: dir)
      raw_dump = <<~SQL
        -- PostgreSQL database dump

        \\restrict mNBJBa6sRandomToken12345

        CREATE TABLE public.posts (id bigint);

        \\unrestrict mNBJBa6sRandomToken12345
      SQL

      normalized_path = File.join(dir, "schema_normalized.sql")
      migrator.dump_schema(output_path: normalized_path, database_url: "postgres://localhost/app", runner: ->(_c) { raw_dump })
      normalized = File.read(normalized_path)
      assert_not_includes(normalized, "\\restrict")
      assert_not_includes(normalized, "\\unrestrict")
      assert_includes(normalized, "CREATE TABLE public.posts (id bigint);")

      raw_path = File.join(dir, "schema_raw.sql")
      migrator.dump_schema(output_path: raw_path, database_url: "postgres://localhost/app", runner: ->(_c) { raw_dump }, normalize: false)
      assert_includes(File.read(raw_path), "\\restrict mNBJBa6sRandomToken12345")
      assert_includes(File.read(raw_path), "\\unrestrict mNBJBa6sRandomToken12345")
    end
  end
end
