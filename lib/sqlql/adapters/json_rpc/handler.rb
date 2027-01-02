# frozen_string_literal: true

require "json"
require_relative "../../core/live_query"
require_relative "../invocation"

module SQLQL
  module Adapters
    module JSONRPC
      # Transport-agnostic JSON-RPC 2.0 binding for SQLQL Query and Command.
      # See docs/json-rpc.md.
      #
      # Methods (params are always by-name objects):
      #   sqlql.query   { sql, why?, min_lsn? }
      #                 -> { rows }
      #   sqlql.command { name, args?, why?, confirmation_token? }
      #                 -> { result, lsn? }
      #                  | { confirmation_required: true, confirmation_token, preview }
      #
      # Authentication belongs to the transport: the caller passes the
      # already-authenticated `auth` hash, one per message or batch.
      class Handler
        PARSE_ERROR = -32700
        INVALID_REQUEST = -32600
        METHOD_NOT_FOUND = -32601
        INVALID_PARAMS = -32602
        INTERNAL_ERROR = -32603
        SERVER_ERROR = -32000

        QUERY_METHOD = "sqlql.query"
        COMMAND_METHOD = "sqlql.command"
        QUERY_PARAMS = %w[sql why min_lsn].freeze
        COMMAND_PARAMS = %w[name args why confirmation_token].freeze
        DEFAULT_MAX_BATCH_SIZE = 20

        # Maps an engine status to a JSON-RPC error code. 400 is the caller's
        # params; other 4xx land in the implementation-defined server range as
        # -32000 - (status - 400), e.g. 403 -> -32003; everything else is
        # -32000. The original status is always repeated in `error.data`.
        def self.error_code_for(status)
          return INVALID_PARAMS if status == 400
          return SERVER_ERROR - (status - 400) if status > 400 && status < 500

          SERVER_ERROR
        end

        # max_batch_size:   calls accepted in one batch; 0 disables batches.
        # max_result_bytes: upper bound for one call's serialized result.
        def initialize(dispatcher:, max_batch_size: DEFAULT_MAX_BATCH_SIZE, max_result_bytes: nil)
          @dispatcher = dispatcher
          @max_batch_size = max_batch_size
          @max_result_bytes = max_result_bytes
        end

        # Returns the response as a Hash (single call), an Array (batch), or
        # nil when there is nothing to send back (notifications only).
        #
        # An unexpected exception inside one call becomes an "Internal error"
        # response for that call, so the calls of a batch that already ran
        # keep their answers. on_internal_error.(exception, request_id) is the
        # transport's chance to log it; the client never sees the detail.
        def handle(raw_body, auth:, request_id:, default_why: nil, on_internal_error: nil)
          body = raw_body.dup.force_encoding(Encoding::UTF_8)
          return error_response(nil, PARSE_ERROR, "Parse error") unless body.valid_encoding?

          message = begin
            JSON.parse(body)
          rescue JSON::ParserError
            return error_response(nil, PARSE_ERROR, "Parse error")
          end

          return handle_batch(message, auth, request_id, default_why, on_internal_error) if message.is_a?(Array)

          handle_message(message, auth, request_id, default_why, on_internal_error)
        end

        # Serializes what #handle returned. Calls in a batch may already have
        # committed, so one response JSON cannot represent must not take the
        # others down with it: only that call becomes an "Internal error".
        def serialize(response)
          JSON.generate(response)
        rescue JSON::GeneratorError
          return serialize_or_internal_error(response) unless response.is_a?(Array)

          "[#{response.map { |entry| serialize_or_internal_error(entry) }.join(',')}]"
        end

        private

        def serialize_or_internal_error(entry)
          JSON.generate(entry)
        rescue JSON::GeneratorError
          # The id is safe to echo: #valid_id? only accepts representable ones.
          JSON.generate(error_response(entry["id"], INTERNAL_ERROR, "Internal error", { "status" => 500 }))
        end

        def handle_batch(messages, auth, request_id, default_why, on_internal_error)
          if messages.empty?
            return error_response(nil, INVALID_REQUEST, "Invalid Request")
          end
          if messages.length > @max_batch_size
            return error_response(nil, INVALID_REQUEST, "Invalid Request: batch size limit exceeded (max_batch_size=#{@max_batch_size})")
          end

          responses = []
          messages.each_with_index do |message, index|
            # Each call is audited on its own, so it needs its own request ID.
            response = handle_message(message, auth, "#{request_id}-#{index}", default_why, on_internal_error)
            responses << response unless response.nil?
          end
          responses.empty? ? nil : responses
        end

        def handle_message(message, auth, request_id, default_why, on_internal_error)
          unless message.is_a?(Hash)
            return error_response(nil, INVALID_REQUEST, "Invalid Request")
          end

          has_id = message.key?("id")
          id = message["id"]
          unless valid_id?(id)
            return error_response(nil, INVALID_REQUEST, "Invalid Request")
          end
          unless message["jsonrpc"] == "2.0" && message["method"].is_a?(String)
            return error_response(id, INVALID_REQUEST, "Invalid Request")
          end

          # A notification cannot report a failure or a confirmation challenge
          # back to its sender, so it is dropped instead of being executed.
          return nil unless has_id

          begin
            case message["method"]
            when QUERY_METHOD
              call_query(id, message["params"], auth, request_id, default_why)
            when COMMAND_METHOD
              call_command(id, message["params"], auth, request_id, default_why)
            else
              error_response(id, METHOD_NOT_FOUND, "Method not found")
            end
          rescue StandardError => e
            on_internal_error.call(e, request_id) unless on_internal_error.nil?
            error_response(id, INTERNAL_ERROR, "Internal error", { "status" => 500, "request_id" => request_id })
          end
        end

        def call_query(id, params, auth, request_id, default_why)
          problem = params_problem(params, QUERY_PARAMS)
          return invalid_params(id, problem) unless problem.nil?
          
          problem = "sql must be a string" unless params["sql"].is_a?(String)
          problem ||= string_member_problem(params, "why")
          problem ||= string_member_problem(params, "min_lsn")
          return invalid_params(id, problem) unless problem.nil?

          if Core::LiveQueryParser.parse(params["sql"]).live?
            return outcome_error(
              id,
              501,
              "live queries (EMIT CHANGES) are not supported over JSON-RPC; use the SSE endpoint",
              request_id
            )
          end

          outcome = @dispatcher.query(
            sql: params["sql"],
            auth: auth,
            request_id: request_id,
            why: non_empty_string(params["why"]) || default_why,
            min_lsn: non_empty_string(params["min_lsn"])
          )
          return outcome_error(id, outcome.status, outcome.error, request_id) if outcome.error?

          result_response(id, { "rows" => outcome.rows }, request_id)
        end

        def call_command(id, params, auth, request_id, default_why)
          problem = params_problem(params, COMMAND_PARAMS)
          return invalid_params(id, problem) unless problem.nil?
          
          problem = "name must be a non-empty string" if non_empty_string(params["name"]).nil?
          problem ||= "args must be an object" if params.key?("args") && !params["args"].is_a?(Hash)
          problem ||= string_member_problem(params, "why")
          problem ||= string_member_problem(params, "confirmation_token")
          return invalid_params(id, problem) unless problem.nil?

          outcome = @dispatcher.command(
            name: params["name"],
            args: params.key?("args") ? params["args"] : {},
            auth: auth,
            request_id: request_id,
            why: non_empty_string(params["why"]) || default_why,
            confirmation_token: non_empty_string(params["confirmation_token"])
          )

          if outcome.ok?
            result = { "result" => outcome.result }
            result["lsn"] = outcome.lsn unless outcome.lsn.nil?
            result_response(id, result, request_id)
          elsif outcome.confirmation_required?
            result_response(
              id,
              {
                "confirmation_required" => true,
                "confirmation_token" => outcome.confirmation_token,
                "preview" => outcome.preview
              },
              request_id
            )
          else
            outcome_error(id, outcome.status, outcome.error, request_id)
          end
        end

        # Positional (array) params and unknown members are refused instead of
        # being guessed at.
        def params_problem(params, allowed)
          return "params must be an object" unless params.is_a?(Hash)

          unknown = params.keys - allowed
          return nil if unknown.empty?

          "unknown member: #{unknown.first}"
        end

        def string_member_problem(params, name)
          return nil if !params.key?(name) || params[name].nil? || params[name].is_a?(String)

          "#{name} must be a string"
        end

        # The id is echoed in the response, so one that JSON cannot represent
        # (1e400 parses as Infinity, "\ud800" as invalid UTF-8) is refused
        # before the call runs.
        def valid_id?(id)
          case id
          when nil, Integer then true
          when String then id.valid_encoding?
          when Float then id.finite?
          else false
          end
        end

        def non_empty_string(value)
          return nil unless value.is_a?(String)

          stripped = value.strip
          stripped.empty? ? nil : stripped
        end

        def result_response(id, result, request_id)
          if @max_result_bytes && JSON.generate(result).bytesize > @max_result_bytes
            return outcome_error(
              id,
              413,
              "response size limit exceeded (max_response_bytes=#{@max_result_bytes})",
              request_id
            )
          end

          { "jsonrpc" => "2.0", "id" => id, "result" => result }
        end

        def invalid_params(id, problem)
          error_response(id, INVALID_PARAMS, "Invalid params: #{problem}")
        end

        def outcome_error(id, status, message, request_id)
          error_response(
            id,
            self.class.error_code_for(status),
            message,
            { "status" => status, "request_id" => request_id }
          )
        end

        def error_response(id, code, message, data = nil)
          error = { "code" => code, "message" => message }
          error["data"] = data unless data.nil?
          { "jsonrpc" => "2.0", "id" => id, "error" => error }
        end
      end
    end
  end
end
