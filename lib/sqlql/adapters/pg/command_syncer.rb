# frozen_string_literal: true

require "digest"
require "pg"
require_relative "../../core/command_dsl"

module SQLQL
  module Adapters
    module Pg
      # Declarative, idempotent deployer (`sqlql db sync`) for CommandDSL
      # SECURITY DEFINER stored procedures. Tracks deployed signatures in
      # `sqlql_managed_functions` so stale or removed signatures can be pruned safely.
      class CommandSyncer
        class SyncPlan
          attr_reader :applied_signatures, :pruned_signatures, :statements

          def initialize(applied_signatures:, pruned_signatures:, statements:)
            @applied_signatures = applied_signatures
            @pruned_signatures = pruned_signatures
            @statements = statements
          end
        end

        def initialize(
          connection:,
          owner: nil,
          app_role: "sqlql_app",
          tracking_schema: "public",
          tracking_table: "sqlql_managed_functions"
        )
          Core::CommandDSL.validate_identifier!(tracking_schema, "tracking_schema")
          Core::CommandDSL.validate_identifier!(tracking_table, "tracking_table")
          Core::CommandDSL.validate_identifier!(owner, "owner") unless owner.nil?
          Core::CommandDSL.validate_identifier!(app_role, "app_role") unless app_role.nil?

          @connection = connection
          @owner = owner
          @app_role = app_role
          @tracking_schema = tracking_schema.to_s
          @tracking_table = tracking_table.to_s
        end

        def sync(compiled_commands, prune: false, dry_run: false)
          desired_by_sig = {}
          statements = []
          applied_signatures = []

          compiled_commands.each do |cmd|
            ddl = cmd.to_sql(owner: @owner, app_role: @app_role)
            desired_by_sig[cmd.signature] = {
              command: cmd,
              ddl: ddl,
              checksum: Digest::SHA256.hexdigest(ddl)
            }
            applied_signatures << cmd.signature
            statements << ddl
          end

          existing = fetch_existing_rows
          stale = if prune
            existing.reject { |row| desired_by_sig.key?(row["signature"]) }
          else
            []
          end

          pruned_signatures = stale.map { |row| row["signature"] }
          stale.each do |row|
            statements << row["drop_sql"]
          end

          unless dry_run
            @connection.transaction do |tx|
              ensure_tracking_table!(tx)

              desired_by_sig.each do |sig, entry|
                tx.exec(entry[:ddl])
                tx.exec_params(
                  <<~SQL,
                    INSERT INTO #{qualified_tracking_table} (command_name, signature, drop_sql, checksum, synced_at)
                    VALUES ($1, $2, $3, $4, NOW())
                    ON CONFLICT (signature) DO UPDATE
                      SET command_name = EXCLUDED.command_name,
                          drop_sql = EXCLUDED.drop_sql,
                          checksum = EXCLUDED.checksum,
                          synced_at = NOW()
                  SQL
                  [entry[:command].name, sig, entry[:command].to_drop_sql, entry[:checksum]]
                )
              end

              stale.each do |row|
                tx.exec(row["drop_sql"])
                tx.exec_params(
                  "DELETE FROM #{qualified_tracking_table} WHERE signature = $1",
                  [row["signature"]]
                )
              end
            end
          end

          SyncPlan.new(
            applied_signatures: applied_signatures,
            pruned_signatures: pruned_signatures,
            statements: statements
          )
        end

        private

        def qualified_tracking_table
          %("#{@tracking_schema}"."#{@tracking_table}")
        end

        def ensure_tracking_table!(tx)
          tx.exec(<<~SQL)
            CREATE TABLE IF NOT EXISTS #{qualified_tracking_table} (
              command_name text NOT NULL,
              signature text PRIMARY KEY,
              drop_sql text NOT NULL,
              checksum text NOT NULL,
              synced_at timestamptz NOT NULL DEFAULT NOW()
            )
          SQL
        end

        def fetch_existing_rows
          res = @connection.exec("SELECT command_name, signature, drop_sql FROM #{qualified_tracking_table} ORDER BY signature")
          res.to_a
        rescue ::PG::UndefinedTable
          []
        end
      end
    end
  end
end
