# frozen_string_literal: true

require_relative "validator"
require_relative "label_auth"
require_relative "cte_builder"
require_relative "tabular"
require_relative "type_inferrer"
require_relative "audit"
require_relative "command"

module SQLQL
  module Core
    class QueryRequest
      attr_reader :sql, :context, :role, :actor, :acting_for, :why, :request_id, :min_lsn

      def initialize(sql:, context: nil, role: nil, actor: nil, acting_for: nil, principal: nil, why: nil, request_id: "unknown", min_lsn: nil)
        @sql = sql
        @context = if !context.nil?
          context
        elsif !principal.nil?
          principal.context
        else
          {}
        end
        @role = !role.nil? ? role : (principal.nil? ? nil : principal.role)
        @actor = !actor.nil? ? actor : (principal.nil? ? nil : principal.actor)
        @acting_for = !acting_for.nil? ? acting_for : (principal.nil? ? nil : principal.acting_for)
        @why = why
        @request_id = request_id
        @min_lsn = min_lsn
      end
    end

    class QueryResponse
      attr_reader :status, :rows, :tabular, :error, :audit_event

      def initialize(status:, rows: nil, tabular: nil, error: nil, audit_event: nil)
        @status = status
        @rows = rows
        @tabular = tabular
        @error = error
        @audit_event = audit_event
      end

      def ok?
        @status == 200
      end
    end

    # Transport-agnostic Query & Command execution pipeline.
    # Rack, Rails, MCP, and future Spinel HTTP servers all delegate here.
    class Engine
      attr_reader :schema, :command_registry, :executor

      def initialize(
        schema:,
        parser:,
        executor:,
        require_why: false,
        max_rows: nil,
        audit_logger: nil,
        command_registry: nil,
        command_executor: nil,
        confirmation_store: nil
      )
        @schema = schema
        @parser = parser
        @executor = executor
        @require_why = require_why
        @max_rows = max_rows
        @audit_logger = audit_logger
        @command_registry = command_registry
        @command_executor = command_executor
        @confirmation_store = confirmation_store || ConfirmationStore.new
        @validator = Validator.new(allowed_tables: schema.table_names, parser: parser)
        @label_auth = LabelAuth.new(schema: schema)
      end

      def execute_query(request, live_results: nil)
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
          builder.build(request.sql, parsed_query: validation.parsed_query)
        rescue CTEBuilder::NoVisibleColumnsError => e
          return QueryResponse.new(status: 403, error: e.message)
        end

        rows = begin
          # Compare the policy-expanded SQL before adding the per-request audit tag.
          key = nil
          unless live_results.nil?
            key = [request.sql, request.role, request.context, request.actor, request.acting_for, request.min_lsn, wrapped_sql]
          end
          if !key.nil? && live_results.key?(key)
            live_results[key]
          else
            @executor.execute("#{audit_draft.sql_correlation_comment} #{wrapped_sql}")
          end
        rescue ExecutionError
          return QueryResponse.new(status: 500, error: "query execution failed")
        end

        if @max_rows && rows.length > @max_rows
          return QueryResponse.new(
            status: 413,
            error: "result set too large (max_rows=#{@max_rows} exceeded)"
          )
        end

        live_results[key] = rows unless key.nil?

        final_event = AuditEvent.new(
          request_id: request.request_id,
          kind: :query,
          actor: request.actor,
          acting_for: request.acting_for,
          why: request.why,
          statement: request.sql,
          tables: validation.referenced_tables,
          row_count: rows.length
        )
        @audit_logger.record(final_event) unless @audit_logger.nil?

        QueryResponse.new(status: 200, rows: rows, audit_event: final_event)
      end

      # Execute a validated, CTE-sandboxed query and return column-oriented
      # TabularResult metadata + values. When `tabular_executor` is provided
      # (e.g. Pg::Executor), bypasses `JSON_AGG` to preserve exact PostgreSQL
      # column types and avoid JSON round-tripping; otherwise falls back to the
      # JSON executor plus static TypeInferrer metadata.
      def execute_tabular_query(request, tabular_executor: nil)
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

        tabular = if !tabular_executor.nil?
          wrapped_sql = begin
            builder.build_tabular(request.sql, parsed_query: validation.parsed_query)
          rescue CTEBuilder::NoVisibleColumnsError => e
            return QueryResponse.new(status: 403, error: e.message)
          end

          begin
            tabular_executor.execute_tabular("#{audit_draft.sql_correlation_comment} #{wrapped_sql}")
          rescue ExecutionError
            return QueryResponse.new(status: 500, error: "query execution failed")
          end
        else
          wrapped_sql = begin
            builder.build(request.sql, parsed_query: validation.parsed_query)
          rescue CTEBuilder::NoVisibleColumnsError => e
            return QueryResponse.new(status: 403, error: e.message)
          end

          rows = begin
            @executor.execute("#{audit_draft.sql_correlation_comment} #{wrapped_sql}")
          rescue ExecutionError
            return QueryResponse.new(status: 500, error: "query execution failed")
          end

          inferred = TypeInferrer.new(schema: @schema, parser: @parser).infer(
            request.sql,
            role: request.role,
            parsed_query: validation.parsed_query
          )
          TabularResult.from_rows(rows, inferred_fields: inferred.fields)
        end

        if @max_rows && tabular.row_count > @max_rows
          return QueryResponse.new(
            status: 413,
            error: "result set too large (max_rows=#{@max_rows} exceeded)"
          )
        end

        final_event = AuditEvent.new(
          request_id: request.request_id,
          kind: :query,
          actor: request.actor,
          acting_for: request.acting_for,
          why: request.why,
          statement: request.sql,
          tables: validation.referenced_tables,
          row_count: tabular.row_count
        )
        @audit_logger.record(final_event) unless @audit_logger.nil?

        QueryResponse.new(status: 200, tabular: tabular, audit_event: final_event)
      end

      def approve_command(token:, approver:, approver_role: nil)
        challenge = @confirmation_store.fetch(token)
        if challenge.nil?
          return ConfirmationCheckResult.new(valid: false, error: "invalid or already used confirmation token")
        end

        spec = @command_registry.nil? ? nil : @command_registry.fetch(challenge.command_name)
        allowed_roles = spec.nil? ? nil : spec.approver_roles

        @confirmation_store.approve(
          token: token,
          approver: approver,
          approver_role: approver_role,
          allowed_approver_roles: allowed_roles
        )
      end

      def execute_command(request)
        if @require_why && (request.why.nil? || request.why.strip.empty?)
          return CommandResponse.new(status: 400, error: "why is required")
        end

        spec = @command_registry.nil? ? nil : @command_registry.fetch(request.name)
        if spec.nil?
          return CommandResponse.new(status: 404, error: "unknown command: #{request.name}")
        end

        unless spec.role_allowed?(request.role)
          return CommandResponse.new(
            status: 403,
            error: "role '#{request.role}' is not authorized to execute command '#{spec.name}'"
          )
        end

        arg_error = spec.validate_args(request.args)
        unless arg_error.nil?
          return CommandResponse.new(status: 400, error: arg_error)
        end

        normalized_args = spec.normalize_args(request.args)

        if spec.requires_confirmation?
          if request.confirmation_token.nil? || request.confirmation_token.strip.empty?
            preview = spec.build_preview(normalized_args, request.context)
            challenge = @confirmation_store.create(
              command_name: spec.name,
              args: normalized_args,
              actor: request.actor,
              role: request.role,
              preview: preview,
              ttl_seconds: spec.confirmation_ttl_seconds
            )
            return CommandResponse.new(
              status: 202,
              confirmation_required: true,
              confirmation_token: challenge.token,
              preview: preview
            )
          end

          check = @confirmation_store.consume(
            token: request.confirmation_token,
            command_name: spec.name,
            args: normalized_args,
            actor: request.actor,
            role: request.role,
            require_separate_approval: spec.separate_approver?
          )
          unless check.valid?
            return CommandResponse.new(status: 400, error: check.error)
          end
        end

        audit_draft = AuditEvent.new(
          request_id: request.request_id,
          kind: :command,
          actor: request.actor,
          acting_for: request.acting_for,
          why: request.why,
          statement: spec.name
        )

        result = begin
          spec.handler.execute_command(
            spec: spec,
            args: normalized_args,
            context: request.context,
            correlation_comment: audit_draft.sql_correlation_comment,
            executor: @command_executor || @executor
          )
        rescue CommandInputError => e
          return CommandResponse.new(status: 400, error: e.message)
        rescue ExecutionError
          return CommandResponse.new(status: 500, error: "command execution failed")
        rescue StandardError
          return CommandResponse.new(status: 500, error: "command execution failed")
        end

        final_event = AuditEvent.new(
          request_id: request.request_id,
          kind: :command,
          actor: request.actor,
          acting_for: request.acting_for,
          why: request.why,
          statement: spec.name
        )
        @audit_logger.record(final_event) unless @audit_logger.nil?

        CommandResponse.new(status: 200, result: result, audit_event: final_event)
      end
    end
  end
end
