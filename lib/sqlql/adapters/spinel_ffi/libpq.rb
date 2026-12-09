# frozen_string_literal: true

require "json"
require_relative "../../core/command"

module SQLQL
  module Adapters
    module SpinelFFI
      # Direct libpq FFI bindings for `matz/spinel` AOT native compilation.
      # Links libpq directly at compile time with zero CRuby `pg` gem dependency.
      module LibPQ
        CONNECTION_OK = 0
        PGRES_COMMAND_OK = 1
        PGRES_TUPLES_OK = 2

        ffi_lib [
          "/opt/homebrew/opt/postgresql@18/lib/postgresql/libpq.dylib",
          "/opt/homebrew/opt/postgresql@17/lib/postgresql/libpq.dylib",
          "/opt/homebrew/opt/postgresql@16/lib/postgresql/libpq.dylib",
          "/opt/homebrew/opt/libpq/lib/libpq.dylib",
          "/usr/local/opt/libpq/lib/libpq.dylib",
          "libpq.so.5",
          "pq"
        ]

        ffi_func :PQconnectdb, [:str], :ptr
        ffi_func :PQstatus, [:ptr], :int
        ffi_func :PQfinish, [:ptr], :void
        ffi_func :PQexec, [:ptr, :str], :ptr
        ffi_func :PQresultStatus, [:ptr], :int
        ffi_func :PQntuples, [:ptr], :int
        ffi_func :PQgetisnull, [:ptr, :int, :int], :int
        ffi_func :PQgetvalue, [:ptr, :int, :int], :str
        ffi_func :PQclear, [:ptr], :void
        ffi_func :PQerrorMessage, [:ptr], :str
      end

      # Spinel-native PostgreSQL executor calling libpq directly via Spinel FFI.
      # Implements the same `execute(sql)` contract as `SQLQL::Adapters::Pg::Executor`
      # (stateless CTE JSON_AGG parsing, READ ONLY tx, LOCAL statement_timeout, sanitized errors).
      class LibpqExecutor
        def initialize(read_url:, statement_timeout_ms: 5000, read_only: true)
          @read_url = read_url
          @statement_timeout_ms = statement_timeout_ms
          @read_only = read_only
          @conn = nil
        end

        def execute(sql)
          conn = obtain_connection
          run_command!(conn, "BEGIN")
          begin
            run_command!(conn, "SET TRANSACTION READ ONLY") if @read_only
            if !@statement_timeout_ms.nil?
              run_command!(conn, "SET LOCAL statement_timeout = '#{@statement_timeout_ms}ms'")
            end

            res = LibPQ.PQexec(conn, sql)
            status = LibPQ.PQresultStatus(res)
            if status != LibPQ::PGRES_TUPLES_OK
              LibPQ.PQclear(res)
              raise Core::ExecutionError, "database execution error"
            end

            raw = nil
            if LibPQ.PQntuples(res) > 0 && LibPQ.PQgetisnull(res, 0, 0) == 0
              raw = LibPQ.PQgetvalue(res, 0, 0)
            end
            LibPQ.PQclear(res)

            run_command!(conn, "COMMIT")
            parse_json_agg(raw)
          rescue Core::ExecutionError
            rollback_quietly(conn)
            raise
          rescue StandardError
            rollback_quietly(conn)
            raise Core::ExecutionError, "database execution error"
          end
        end

        def close
          return if @conn.nil?

          LibPQ.PQfinish(@conn)
          @conn = nil
        end

        private

        def obtain_connection
          return @conn unless @conn.nil?

          conn = LibPQ.PQconnectdb(@read_url)
          if LibPQ.PQstatus(conn) != LibPQ::CONNECTION_OK
            LibPQ.PQfinish(conn)
            raise Core::ExecutionError, "database execution error"
          end

          @conn = conn
        end

        def run_command!(conn, sql)
          res = LibPQ.PQexec(conn, sql)
          status = LibPQ.PQresultStatus(res)
          LibPQ.PQclear(res)
          unless status == LibPQ::PGRES_COMMAND_OK || status == LibPQ::PGRES_TUPLES_OK
            raise Core::ExecutionError, "database execution error"
          end
        end

        def rollback_quietly(conn)
          res = LibPQ.PQexec(conn, "ROLLBACK")
          LibPQ.PQclear(res)
        end

        def parse_json_agg(raw)
          return [] if raw.nil? || raw.empty?

          parsed = JSON.parse(raw)
          parsed.is_a?(Array) ? parsed : [parsed]
        end
      end
    end
  end
end
