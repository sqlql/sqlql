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

    # What the shared gate of every query path hands to the execution step:
    # either a `failure` response, or the validated query and its builder.
    class PreparedQuery
      attr_reader :failure, :parsed_query, :tables, :correlation_comment, :builder

      def initialize(failure: nil, parsed_query: nil, tables: nil, correlation_comment: nil, builder: nil)
        @failure = failure
        @parsed_query = parsed_query
        @tables = tables
        @correlation_comment = correlation_comment
        @builder = builder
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
        prepared = prepare_query(request)
        return prepared.failure unless prepared.failure.nil?

        wrapped_sql = begin
          prepared.builder.build(request.sql, parsed_query: prepared.parsed_query)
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
            @executor.execute("#{prepared.correlation_comment} #{wrapped_sql}")
          end
        rescue ExecutionError
          return QueryResponse.new(status: 500, error: "query execution failed")
        end

        return row_limit_exceeded if row_limit_exceeded?(rows.length)

        live_results[key] = rows unless key.nil?

        event = record_query(request, tables: prepared.tables, row_count: rows.length)
        QueryResponse.new(status: 200, rows: rows, audit_event: event)
      end

      # Execute a validated, CTE-sandboxed query and return column-oriented
      # TabularResult metadata + values. When `tabular_executor` is provided
      # (e.g. Pg::Executor), bypasses `JSON_AGG` to preserve exact PostgreSQL
      # column types and avoid JSON round-tripping; otherwise falls back to the
      # JSON executor plus static TypeInferrer metadata.
      def execute_tabular_query(request, tabular_executor: nil)
        prepared = prepare_query(request)
        return prepared.failure unless prepared.failure.nil?

        wrapped_sql = begin
          if tabular_executor.nil?
            prepared.builder.build(request.sql, parsed_query: prepared.parsed_query)
          else
            prepared.builder.build_tabular(request.sql, parsed_query: prepared.parsed_query)
          end
        rescue CTEBuilder::NoVisibleColumnsError => e
          return QueryResponse.new(status: 403, error: e.message)
        end

        tagged_sql = "#{prepared.correlation_comment} #{wrapped_sql}"
        tabular = begin
          if tabular_executor.nil?
            inferred = TypeInferrer.new(schema: @schema, parser: @parser).infer(
              request.sql,
              role: request.role,
              parsed_query: prepared.parsed_query
            )
            TabularResult.from_rows(@executor.execute(tagged_sql), inferred_fields: inferred.fields)
          else
            tabular_executor.execute_tabular(tagged_sql)
          end
        rescue ExecutionError
          return QueryResponse.new(status: 500, error: "query execution failed")
        end

        return row_limit_exceeded if row_limit_exceeded?(tabular.row_count)

        event = record_query(request, tables: prepared.tables, row_count: tabular.row_count)
        QueryResponse.new(status: 200, tabular: tabular, audit_event: event)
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

      private

      # Every query path (JSON rows and tabular) goes through this one gate, so
      # validation and authorization cannot drift apart between formats.
      def prepare_query(request)
        if @require_why && (request.why.nil? || request.why.strip.empty?)
          return PreparedQuery.new(failure: QueryResponse.new(status: 400, error: "why is required"))
        end

        validation = @validator.validate(request.sql)
        unless validation.valid?
          return PreparedQuery.new(failure: QueryResponse.new(status: 400, error: validation.error))
        end

        if !request.role.nil?
          auth_result = @label_auth.authorize(validation.parsed_query, role: request.role)
          unless auth_result.authorized?
            return PreparedQuery.new(failure: QueryResponse.new(status: 403, error: auth_result.error))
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

        PreparedQuery.new(
          parsed_query: validation.parsed_query,
          tables: validation.referenced_tables,
          correlation_comment: audit_draft.sql_correlation_comment,
          builder: CTEBuilder.new(
            schema: @schema,
            context: request.context,
            role: request.role,
            max_rows: @max_rows,
            parser: @parser
          )
        )
      end

      def row_limit_exceeded?(row_count)
        !@max_rows.nil? && row_count > @max_rows
      end

      def row_limit_exceeded
        QueryResponse.new(
          status: 413,
          error: "result set too large (max_rows=#{@max_rows} exceeded)"
        )
      end

      def record_query(request, tables:, row_count:)
        event = AuditEvent.new(
          request_id: request.request_id,
          kind: :query,
          actor: request.actor,
          acting_for: request.acting_for,
          why: request.why,
          statement: request.sql,
          tables: tables,
          row_count: row_count
        )
        @audit_logger.record(event) unless @audit_logger.nil?
        event
      end
    end
  end
end
