# frozen_string_literal: true

require "digest"
require "fileutils"
require "open3"
require "pg"
require_relative "../../core/command_dsl"

module SQLQL
  module Adapters
    module Pg
      # Forward-only PostgreSQL SQL migration runner (no `down` migrations).
      # Each plain `.sql` file runs inside a PostgreSQL transaction unless
      # `-- sqlql:no-transaction` is present (e.g. for `CREATE INDEX CONCURRENTLY`).
      class Migrator
        class MigrationError < StandardError; end
        class ChecksumMismatchError < MigrationError; end

        FILENAME_PATTERN = /\A(\d+)_(.+)\.sql\z/
        NO_TX_DIRECTIVE = /^\s*--\s*sqlql:no-transaction\b/i
        PG_RESTRICT_LINE = /^\\(?:un)?restrict\b[^\n]*\n(?:[ \t]*\n)?/

        class MigrationFile
          attr_reader :version, :name, :filename, :path, :sql, :checksum

          def initialize(version:, name:, filename:, path:, sql:, checksum:, transactional:)
            @version = version
            @name = name
            @filename = filename
            @path = path
            @sql = sql
            @checksum = checksum
            @transactional = transactional
          end

          def transactional?
            @transactional
          end
        end

        class MigrateResult
          attr_reader :applied, :skipped_count

          def initialize(applied:, skipped_count:, dry_run: false)
            @applied = applied
            @skipped_count = skipped_count
            @dry_run = dry_run
          end

          def dry_run?
            @dry_run
          end
        end

        def initialize(
          connection:,
          migrations_dir:,
          tracking_schema: "public",
          tracking_table: "sqlql_schema_migrations"
        )
          Core::CommandDSL.validate_identifier!(tracking_schema, "tracking_schema")
          Core::CommandDSL.validate_identifier!(tracking_table, "tracking_table")

          @connection = connection
          @migrations_dir = migrations_dir
          @tracking_schema = tracking_schema.to_s
          @tracking_table = tracking_table.to_s
        end

        def migrations
          return [] unless Dir.exist?(@migrations_dir)

          entries = Dir.children(@migrations_dir).sort
          files = []
          entries.each do |filename|
            match = FILENAME_PATTERN.match(filename)
            next unless match

            path = File.join(@migrations_dir, filename)
            next unless File.file?(path)

            sql = File.read(path)
            files << MigrationFile.new(
              version: match[1],
              name: match[2],
              filename: filename,
              path: path,
              sql: sql,
              checksum: Digest::SHA256.hexdigest(sql),
              transactional: !NO_TX_DIRECTIVE.match?(sql)
            )
          end
          files.sort_by { |f| f.version }
        end

        def applied_versions
          rows = fetch_applied_rows
          map = {}
          rows.each do |row|
            map[row["version"]] = {
              filename: row["filename"],
              checksum: row["checksum"]
            }
          end
          map
        end

        def pending
          applied = applied_versions
          migrations.reject { |m| applied.key?(m.version) }
        end

        def status
          applied = applied_versions
          migrations.map do |m|
            {
              version: m.version,
              filename: m.filename,
              status: applied.key?(m.version) ? :applied : :pending,
              transactional: m.transactional?
            }
          end
        end

        def verify_checksums!
          applied = applied_versions
          migrations.each do |m|
            record = applied[m.version]
            next if record.nil?
            next if record[:checksum] == m.checksum

            raise ChecksumMismatchError,
                  "checksum mismatch for applied migration #{m.filename} (expected #{record[:checksum]}, got #{m.checksum})"
          end
          true
        end

        def migrate(dry_run: false, verify_checksums: true)
          ensure_tracking_table! unless dry_run
          verify_checksums! if verify_checksums

          all = migrations
          applied_map = applied_versions
          to_apply = all.reject { |m| applied_map.key?(m.version) }

          unless dry_run
            to_apply.each do |migration|
              apply_one(migration)
            end
          end

          MigrateResult.new(
            applied: to_apply,
            skipped_count: all.length - to_apply.length,
            dry_run: dry_run
          )
        end

        def dump_schema(output_path:, database_url:, runner: nil, normalize: true)
          cmd = ["pg_dump", "--schema-only", "--no-owner", "--no-privileges", database_url]
          schema_sql = if runner
            runner.call(cmd)
          else
            stdout, stderr, st = Open3.capture3(*cmd)
            raise MigrationError, "pg_dump failed: #{stderr}" unless st.success?

            stdout
          end

          schema_sql = normalize_schema_dump(schema_sql) if normalize

          FileUtils.mkdir_p(File.dirname(output_path))
          File.write(output_path, schema_sql)
          output_path
        end

        private

        def normalize_schema_dump(sql)
          sql.gsub(PG_RESTRICT_LINE, "")
        end

        def qualified_tracking_table
          %("#{@tracking_schema}"."#{@tracking_table}")
        end

        def ensure_tracking_table!
          @connection.exec(<<~SQL)
            CREATE TABLE IF NOT EXISTS #{qualified_tracking_table} (
              version text PRIMARY KEY,
              filename text NOT NULL,
              checksum text NOT NULL,
              applied_at timestamptz NOT NULL DEFAULT NOW()
            )
          SQL
        end

        def fetch_applied_rows
          res = @connection.exec("SELECT version, filename, checksum FROM #{qualified_tracking_table} ORDER BY version")
          res.to_a
        rescue ::PG::UndefinedTable
          []
        end

        def apply_one(migration)
          insert_sql = "INSERT INTO #{qualified_tracking_table} (version, filename, checksum) VALUES ($1, $2, $3)"
          params = [migration.version, migration.filename, migration.checksum]

          if migration.transactional?
            @connection.transaction do |tx|
              tx.exec(migration.sql)
              tx.exec_params(insert_sql, params)
            end
          else
            @connection.exec(migration.sql)
            @connection.exec_params(insert_sql, params)
          end
        end
      end
    end
  end
end
