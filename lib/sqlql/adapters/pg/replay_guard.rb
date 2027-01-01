# frozen_string_literal: true

require "pg"
require_relative "../http_signature/error"
require_relative "../http_signature/nonce_key"

module SQLQL
  module Adapters
    module Pg
      # `replay_guard` for HTTPSignature::Verifier that is shared by every
      # process using the same database. Each `keyid` + `nonce` pair can be
      # inserted once; the primary key decides concurrent attempts.
      #
      # `connection_factory` must return a connection to the primary that
      # nothing else uses: inside a caller's transaction a rollback would
      # forget the nonce. It is called lazily, and again after the connection
      # breaks.
      #
      # Database errors refuse the signature (`:replay_guard_unavailable`).
      class ReplayGuard
        DEFAULT_TABLE = "public.sqlql_signature_nonces"
        TABLE_PATTERN = /\A[a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z_][a-zA-Z0-9_]*\z/
        # Rows outlive their signature by this much, so a server whose clock
        # runs behind the database's cannot accept one already purged.
        PURGE_MARGIN_SECONDS = 300

        # DDL for a migration. The connecting role needs SELECT, INSERT and
        # DELETE on the table.
        def self.create_table_sql(table: DEFAULT_TABLE)
          quoted = quote_table(table)
          <<~SQL
            CREATE TABLE #{quoted} (
              nonce_digest text PRIMARY KEY,
              valid_until timestamptz NOT NULL
            );
            CREATE INDEX ON #{quoted} (valid_until);
          SQL
        end

        def self.quote_table(table)
          raise ArgumentError, "table must be schema.table: #{table}" unless TABLE_PATTERN.match?(table.to_s)

          table.to_s.split(".").map { |part| %("#{part}") }.join(".")
        end

        def initialize(connection_factory:, table: DEFAULT_TABLE, purge_interval_seconds: 60)
          @connection_factory = connection_factory
          @table = self.class.quote_table(table)
          @purge_interval_seconds = purge_interval_seconds
          @connection = nil
          @purged_at = nil
          @mutex = Mutex.new
        end

        def call(verification)
          digest = HTTPSignature::NonceKey.digest(verification)
          @mutex.synchronize do
            fresh = remember(digest, verification.valid_until)
            purge_if_due
            fresh
          end
        end

        def close
          @mutex.synchronize { discard_connection }
        end

        private

        def remember(digest, valid_until)
          result = connection.exec_params(
            "INSERT INTO #{@table} (nonce_digest, valid_until) " \
            "VALUES ($1, to_timestamp($2::bigint)) ON CONFLICT DO NOTHING",
            [digest, valid_until]
          )
          result.cmd_tuples == 1
        rescue ::PG::Error
          discard_connection
          raise HTTPSignature::Error, :replay_guard_unavailable
        end

        # The nonce is already stored, so a failed purge only leaves old rows
        # behind and must not change the outcome.
        def purge_if_due
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          return if !@purged_at.nil? && now - @purged_at < @purge_interval_seconds

          @purged_at = now
          connection.exec_params(
            "DELETE FROM #{@table} WHERE valid_until < now() - make_interval(secs => $1::integer)",
            [PURGE_MARGIN_SECONDS]
          )
        rescue ::PG::Error => e
          discard_connection
          warn "sqlql: purging expired signature nonces failed (#{e.class})"
        end

        def connection
          @connection ||= @connection_factory.call
        end

        def discard_connection
          @connection&.close
        rescue ::PG::Error
          nil # already closed
        ensure
          @connection = nil
        end
      end
    end
  end
end
