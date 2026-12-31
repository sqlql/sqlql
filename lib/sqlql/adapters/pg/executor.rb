# frozen_string_literal: true

require "json"
require "pg"
require "uri"
require_relative "../../core/command"
require_relative "../../core/tabular"

module SQLQL
  module Adapters
    module Pg
      # PostgreSQL executor adapter supporting separate read_url / write_url
      # endpoints (with single-URL fallback), transaction-scoped statement_timeout
      # (PgBouncer / RDS Proxy friendly), JSON_AGG parsing, and PG::Error sanitization.
      class Executor
        IDENTIFIER_PATTERN = /\A[a-zA-Z_][a-zA-Z0-9_]*\z/
        LSN_PATTERN = /\A[0-9A-Fa-f]+\/[0-9A-Fa-f]+\z/

        # Standard PostgreSQL built-in type OIDs (pg_type.dat).
        PG_OID_TYPES = {
          16 => "bool",
          17 => "bytea",
          18 => "char",
          19 => "name",
          20 => "int8",
          21 => "int2",
          23 => "int4",
          25 => "text",
          26 => "oid",
          114 => "json",
          142 => "xml",
          199 => "json[]",
          650 => "cidr",
          700 => "float4",
          701 => "float8",
          774 => "macaddr8",
          790 => "money",
          829 => "macaddr",
          869 => "inet",
          1000 => "bool[]",
          1001 => "bytea[]",
          1005 => "int2[]",
          1007 => "int4[]",
          1009 => "text[]",
          1014 => "bpchar[]",
          1015 => "varchar[]",
          1016 => "int8[]",
          1021 => "float4[]",
          1022 => "float8[]",
          1028 => "oid[]",
          1041 => "inet[]",
          1042 => "bpchar",
          1043 => "varchar",
          1082 => "date",
          1083 => "time",
          1114 => "timestamp",
          1115 => "timestamp[]",
          1182 => "date[]",
          1183 => "time[]",
          1184 => "timestamptz",
          1185 => "timestamptz[]",
          1186 => "interval",
          1187 => "interval[]",
          1231 => "numeric[]",
          1266 => "timetz",
          1270 => "timetz[]",
          1560 => "bit",
          1562 => "varbit",
          1700 => "numeric",
          2205 => "regclass",
          2206 => "regtype",
          2950 => "uuid",
          2951 => "uuid[]",
          3220 => "pg_lsn",
          3614 => "tsvector",
          3615 => "tsquery",
          3802 => "jsonb",
          3807 => "jsonb[]",
          3904 => "int4range",
          3906 => "numrange",
          3908 => "tsrange",
          3910 => "tstzrange",
          3912 => "daterange",
          3926 => "int8range",
          4072 => "jsonpath"
        }.freeze

        attr_reader :read_url, :write_url, :statement_timeout_ms

        def initialize(
          url: nil,
          read_url: nil,
          write_url: nil,
          connection: nil,
          read_connection: nil,
          write_connection: nil,
          password_provider: nil,
          read_password_provider: nil,
          write_password_provider: nil,
          statement_timeout_ms: 5000,
          read_only: true,
          capture_write_lsn: false,
          connection_factory: nil
        )
          @read_url = read_url || url
          @write_url = write_url || url || read_url
          @external_read_connection = read_connection || connection
          @external_write_connection = write_connection || connection || read_connection
          @read_password_provider = read_password_provider || password_provider
          @write_password_provider = write_password_provider || password_provider || read_password_provider

          if @external_read_connection.nil? && @read_url.nil? && @external_write_connection.nil? && @write_url.nil?
            raise ArgumentError, "url, read_url/write_url, or connection is required"
          end

          unless statement_timeout_ms.nil? || (statement_timeout_ms.is_a?(Integer) && statement_timeout_ms > 0)
            raise ArgumentError, "statement_timeout_ms must be nil or a positive Integer"
          end

          @statement_timeout_ms = statement_timeout_ms
          @read_only = read_only
          @capture_write_lsn = capture_write_lsn
          @write_lsns = ObjectSpace::WeakKeyMap.new
          @connection_factory = connection_factory || ->(conn_url) { ::PG.connect(conn_url) }
          @owned_read_connection = nil
          @owned_write_connection = nil
          @mutex = Mutex.new
        end

        # Rack reads this after the transaction lock has been released.
        def last_write_lsn
          @mutex.synchronize { @write_lsns[Fiber.current] }
        end

        def with_min_lsn(min_lsn)
          prev = Thread.current[:sqlql_min_lsn]
          Thread.current[:sqlql_min_lsn] = min_lsn
          yield
        ensure
          Thread.current[:sqlql_min_lsn] = prev
        end

        def execute(sql, min_lsn: nil)
          result = run_read_query(sql, min_lsn: min_lsn)
          parse_json_agg_result(result)
        rescue ::PG::QueryCanceled
          raise Core::ExecutionError, "query timed out"
        rescue ::PG::Error
          raise Core::ExecutionError, "database execution error"
        rescue JSON::ParserError
          raise Core::ExecutionError, "invalid query result payload"
        end

        # Execute a tabular (non-JSON_AGG) read query and extract column-oriented
        # values + PostgreSQL type OIDs directly from PG::Result without allocating
        # per-row Hashes or round-tripping through JSON.
        def execute_tabular(sql, min_lsn: nil)
          result = run_read_query(sql, min_lsn: min_lsn)
          build_tabular_result(result)
        rescue ::PG::QueryCanceled
          raise Core::ExecutionError, "query timed out"
        rescue ::PG::Error
          raise Core::ExecutionError, "database execution error"
        end

        def execute_procedure(schema:, function_name:, params: [], correlation_comment: nil)
          schema_str = schema.to_s
          func_str = function_name.to_s
          validate_identifier!(schema_str, "schema")
          validate_identifier!(func_str, "function_name")

          placeholders = (1..params.length).map { |i| "$#{i}" }.join(", ")
          prefix = if correlation_comment.nil? || correlation_comment.empty?
            ""
          else
            "#{correlation_comment} "
          end
          sql = %(#{prefix}SELECT * FROM "#{schema_str}"."#{func_str}"(#{placeholders}))

          result = @mutex.synchronize do
            conn = obtain_write_connection
            conn.transaction do |tx|
              apply_statement_timeout(tx)
              res = tx.exec_params(sql, params)
              if @capture_write_lsn
                lsn_res = tx.exec("SELECT pg_current_wal_lsn()::text")
                @write_lsns[Fiber.current] = lsn_res.ntuples > 0 ? lsn_res.getvalue(0, 0) : nil
              end
              res
            end
          end

          result.to_a
        rescue ::PG::QueryCanceled
          raise Core::ExecutionError, "command timed out"
        rescue ::PG::Error => e
          domain_message = extract_domain_error_message(e)
          raise Core::CommandInputError, domain_message unless domain_message.nil?

          raise Core::ExecutionError, "database execution error"
        end

        def close
          @mutex.synchronize do
            closed = []
            [@owned_read_connection, @owned_write_connection].each do |conn|
              next if conn.nil? || closed.include?(conn)

              conn.close
              closed << conn
            end
            @owned_read_connection = nil
            @owned_write_connection = nil
          end
        end

        private

        def obtain_read_connection_for_lsn(min_lsn)
          read_conn = obtain_read_connection
          return read_conn if min_lsn.nil? || min_lsn.empty?
          return read_conn unless LSN_PATTERN.match?(min_lsn)

          check = read_conn.exec(
            "SELECT (NOT pg_is_in_recovery()) OR (pg_last_wal_replay_lsn() >= '#{min_lsn}'::pg_lsn)"
          )
          val = check.ntuples > 0 ? check.getvalue(0, 0) : nil
          caught_up = (val == "t" || val == true)
          caught_up ? read_conn : obtain_write_connection
        end

        def obtain_read_connection
          return @external_read_connection unless @external_read_connection.nil?

          @owned_read_connection ||= @connection_factory.call(resolve_url(@read_url, @read_password_provider))
          if shared_url? && @owned_write_connection.nil?
            @owned_write_connection = @owned_read_connection
          end
          @owned_read_connection
        end

        def obtain_write_connection
          return @external_write_connection unless @external_write_connection.nil?

          if shared_url? && !@owned_read_connection.nil?
            @owned_write_connection ||= @owned_read_connection
          else
            @owned_write_connection ||= @connection_factory.call(resolve_url(@write_url, @write_password_provider))
          end
          @owned_write_connection
        end

        def resolve_url(base_url, password_provider)
          return base_url if password_provider.nil? || base_url.nil?

          token = password_provider.respond_to?(:token) ? password_provider.token : password_provider.call
          uri = URI.parse(base_url)
          uri.password = URI.encode_www_form_component(token.to_s)
          uri.to_s
        end

        def shared_url?
          !@read_url.nil? && @read_url == @write_url && @read_password_provider == @write_password_provider
        end

        def apply_statement_timeout(tx)
          return if @statement_timeout_ms.nil?

          tx.exec("SET LOCAL statement_timeout = '#{@statement_timeout_ms}ms'")
        end

        def run_read_query(sql, min_lsn: nil)
          effective_min_lsn = min_lsn || Thread.current[:sqlql_min_lsn]
          @mutex.synchronize do
            conn = obtain_read_connection_for_lsn(effective_min_lsn)
            conn.transaction do |tx|
              tx.exec("SET TRANSACTION READ ONLY") if @read_only
              apply_statement_timeout(tx)
              tx.exec(sql)
            end
          end
        end

        def build_tabular_result(result)
          nfields = result.nfields
          ntuples = result.ntuples
          columns = Array.new(nfields)
          column_values = Array.new(nfields)

          i = 0
          while i < nfields
            oid = result.ftype(i)
            mod = result.fmod(i)
            columns[i] = Core::TabularColumn.new(
              name: result.fname(i),
              pg_type: PG_OID_TYPES[oid] || "unknown",
              pg_oid: oid,
              pg_mod: mod,
              nullable: true
            )
            column_values[i] = result.column_values(i)
            i += 1
          end

          Core::TabularResult.new(
            columns: columns,
            column_values: column_values,
            row_count: ntuples
          )
        end

        def parse_json_agg_result(result)
          return [] if result.ntuples == 0

          raw = result.getvalue(0, 0)
          return [] if raw.nil?
          return raw if raw.is_a?(Array)

          parsed = JSON.parse(raw)
          parsed.is_a?(Array) ? parsed : [parsed]
        end

        def validate_identifier!(value, label)
          unless IDENTIFIER_PATTERN.match?(value)
            raise ArgumentError, "invalid #{label}: #{value}"
          end
        end

        # Pass through user-defined PL/pgSQL domain errors (SQLSTATE P0001..P0099)
        # raised by CommandDSL `guard` blocks as safe CommandInputError messages.
        def extract_domain_error_message(pg_error)
          result = pg_error.respond_to?(:result) ? pg_error.result : nil
          return nil if result.nil? || !result.respond_to?(:error_field)

          sqlstate = result.error_field(::PG::PG_DIAG_SQLSTATE)
          return nil unless sqlstate.is_a?(String) && /\AP00[0-9]{2}\z/.match?(sqlstate)

          primary = result.error_field(::PG::PG_DIAG_MESSAGE_PRIMARY)
          return primary unless primary.nil? || primary.strip.empty?

          "command validation failed"
        end
      end
    end
  end
end
