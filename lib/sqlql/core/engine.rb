# frozen_string_literal: true

require_relative "validator"
require_relative "label_auth"
require_relative "cte_builder"
require_relative "audit"

module SQLQL
  module Core
    class ExecutionError < StandardError; end

    class QueryRequest
      attr_reader :sql, :context, :role, :actor, :why, :request_id

      def initialize(sql:, context: {}, role: nil, actor: nil, why: nil, request_id: "unknown")
        @sql = sql
        @context = context
        @role = role
        @actor = actor
        @why = why
        @request_id = request_id
      end
    end

    class QueryResponse
      attr_reader :status, :rows, :error, :audit_event

      def initialize(status:, rows: nil, error: nil, audit_event: nil)
        @status = status
        @rows = rows
        @error = error
        @audit_event = audit_event
      end

      def ok?
        @status == 200
      end
    end

    # Transport-agnostic Query execution pipeline.
    # Rack, Rails, MCP, and future Spinel HTTP servers all delegate here.
    class Engine
      def initialize(schema:, parser:, executor:, require_why: false, max_rows: nil, audit_logger: nil)
        @schema = schema
        @parser = parser
        @executor = executor
        @require_why = require_why
        @max_rows = max_rows
        @audit_logger = audit_logger
        @validator = Validator.new(allowed_tables: schema.table_names, parser: parser)
        @label_auth = LabelAuth.new(schema: schema)
      end

      def execute_query(request)
        if @require_why && (request.why.nil? || request.why.strip.empty?)
          return QueryResponse.new(status: 400, error: "why is required")
        end

        validation = @validator.validate(request.sql)
        unless validation.valid?
          return QueryResponse.new(status: 400, error: validation.error)
        end

        if !request.role.nil?
          auth_result = @label_auth.authorize(validation.parsed_query, role: request.role)
          unless auth_result.authorized?
            return QueryResponse.new(status: 403, error: auth_result.error)
          end
        end

        audit_draft = AuditEvent.new(
          request_id: request.request_id,
          kind: :query,
          actor: request.actor,
          why: request.why,
          statement: request.sql,
          tables: validation.referenced_tables
        )

        builder = CTEBuilder.new(
          schema: @schema,
          context: request.context,
          role: request.role,
          max_rows: @max_rows,
          parser: @parser
        )

        wrapped_sql = begin
          builder.build(
            request.sql,
            parsed_query: validation.parsed_query,
            correlation_comment: audit_draft.sql_correlation_comment
          )
        rescue CTEBuilder::NoVisibleColumnsError => e
          return QueryResponse.new(status: 403, error: e.message)
        end

        rows = begin
          @executor.execute(wrapped_sql)
        rescue ExecutionError
          return QueryResponse.new(status: 500, error: "query execution failed")
        end

        if @max_rows && rows.length > @max_rows
          return QueryResponse.new(
            status: 413,
            error: "result set too large (max_rows=#{@max_rows} exceeded)"
          )
        end

        final_event = AuditEvent.new(
          request_id: request.request_id,
          kind: :query,
          actor: request.actor,
          why: request.why,
          statement: request.sql,
          tables: validation.referenced_tables,
          row_count: rows.length
        )
        @audit_logger.record(final_event) unless @audit_logger.nil?

        QueryResponse.new(status: 200, rows: rows, audit_event: final_event)
      end
    end
  end
end
