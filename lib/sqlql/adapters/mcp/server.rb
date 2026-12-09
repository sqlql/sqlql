# frozen_string_literal: true

require "json"
require "securerandom"
require_relative "../../version"
require_relative "../../core/engine"

module SQLQL
  module Adapters
    module MCP
      # Transport-agnostic MCP (Model Context Protocol) JSON-RPC 2.0 server adapter.
      # Automatically generates 3 AI-agent tools from Core::Schema & Core::CommandRegistry:
      #   - describe_schema
      #   - query (sql, why required)
      #   - run_command (name, args, why required; optional confirmation_token)
      class Server
        PROTOCOL_VERSION = "2025-03-26"
        PARSE_ERROR = -32700
        INVALID_REQUEST = -32600
        METHOD_NOT_FOUND = -32601
        INVALID_PARAMS = -32602

        def initialize(
          engine:,
          schema: nil,
          command_registry: nil,
          server_name: "sqlql",
          server_version: SQLQL::VERSION,
          request_id_generator: nil
        )
          @engine = engine
          @schema = schema || engine.schema
          @command_registry = command_registry || engine.command_registry
          @server_name = server_name
          @server_version = server_version
          @request_id_generator = request_id_generator || -> { SecureRandom.uuid }
        end

        def handle_json(json_str, context: {}, role: nil, actor: nil, request_id: nil)
          parsed = begin
            JSON.parse(json_str)
          rescue JSON::ParserError
            return JSON.generate(jsonrpc_error(nil, PARSE_ERROR, "Parse error"))
          end

          response = handle_request(parsed, context: context, role: role, actor: actor, request_id: request_id)
          response.nil? ? nil : JSON.generate(response)
        end

        def handle_request(message, context: {}, role: nil, actor: nil, request_id: nil)
          unless message.is_a?(Hash) && message["jsonrpc"] == "2.0" && message["method"].is_a?(String)
            id = message.is_a?(Hash) ? message["id"] : nil
            return jsonrpc_error(id, INVALID_REQUEST, "Invalid Request")
          end

          is_notification = !message.key?("id")
          id = message["id"]
          method_name = message["method"]
          params = message["params"]

          return nil if is_notification

          case method_name
          when "initialize"
            jsonrpc_result(id, {
              "protocolVersion" => PROTOCOL_VERSION,
              "capabilities" => { "tools" => {} },
              "serverInfo" => {
                "name" => @server_name,
                "version" => @server_version
              }
            })
          when "ping"
            jsonrpc_result(id, {})
          when "tools/list"
            jsonrpc_result(id, { "tools" => tool_definitions(role: role) })
          when "tools/call"
            handle_tool_call(
              id: id,
              params: params,
              context: context,
              role: role,
              actor: actor,
              request_id: request_id || @request_id_generator.call
            )
          else
            jsonrpc_error(id, METHOD_NOT_FOUND, "Method not found: #{method_name}")
          end
        end

        def tool_definitions(role: nil)
          visible_commands = visible_commands_for_role(role)
          name_prop = {
            "type" => "string",
            "description" => "Registered command name to execute"
          }
          unless visible_commands.empty?
            name_prop["enum"] = visible_commands.map { |c| c.name }
          end

          [
            {
              "name" => "describe_schema",
              "description" => "Inspect accessible tables, role-filtered columns with security labels, virtual CTEs, and available commands.",
              "inputSchema" => {
                "type" => "object",
                "properties" => {},
                "additionalProperties" => false
              }
            },
            {
              "name" => "query",
              "description" => "Execute a read-only PostgreSQL SELECT query against permitted tables.",
              "inputSchema" => {
                "type" => "object",
                "properties" => {
                  "sql" => {
                    "type" => "string",
                    "description" => "Single read-only PostgreSQL SELECT statement"
                  },
                  "why" => {
                    "type" => "string",
                    "description" => "Required audit reason explaining why this query is executed"
                  }
                },
                "required" => %w[sql why],
                "additionalProperties" => false
              }
            },
            {
              "name" => "run_command",
              "description" => "Execute a registered mutation command. Destructive commands return a preview and confirmation_token on the first call; re-call with confirmation_token after confirmation.",
              "inputSchema" => {
                "type" => "object",
                "properties" => {
                  "name" => name_prop,
                  "args" => {
                    "type" => "object",
                    "description" => "Command arguments object matching the command's parameter schema"
                  },
                  "why" => {
                    "type" => "string",
                    "description" => "Required audit reason explaining why this command is executed"
                  },
                  "confirmation_token" => {
                    "type" => "string",
                    "description" => "Confirmation token from a previous preview response for destructive commands"
                  }
                },
                "required" => %w[name args why],
                "additionalProperties" => false
              }
            }
          ]
        end

        private

        def handle_tool_call(id:, params:, context:, role:, actor:, request_id:)
          unless params.is_a?(Hash) && params["name"].is_a?(String)
            return jsonrpc_error(id, INVALID_PARAMS, "Invalid params: tool name is required")
          end

          tool_name = params["name"]
          arguments = params["arguments"] || {}
          unless arguments.is_a?(Hash)
            return jsonrpc_error(id, INVALID_PARAMS, "Invalid params: arguments must be an object")
          end

          case tool_name
          when "describe_schema"
            result = call_describe_schema(role: role)
            jsonrpc_result(id, result)
          when "query"
            result = call_query(arguments: arguments, context: context, role: role, actor: actor, request_id: request_id)
            jsonrpc_result(id, result)
          when "run_command"
            result = call_run_command(arguments: arguments, context: context, role: role, actor: actor, request_id: request_id)
            jsonrpc_result(id, result)
          else
            jsonrpc_error(id, INVALID_PARAMS, "Unknown tool: #{tool_name}")
          end
        end

        def call_describe_schema(role:)
          tables = []
          @schema.tables.each do |table|
            visible_cols = table.visible_columns(role: role, label_policy: @schema.label_policy)
            next if visible_cols.empty?

            entry = {
              "name" => table.name,
              "columns" => visible_cols.map do |col|
                col_hash = {
                  "name" => col.name,
                  "label" => col.label.to_s
                }
                col_hash["type"] = col.type unless col.type.nil?
                col_hash["description"] = col.description unless col.description.nil?
                col_hash
              end
            }
            entry["description"] = table.description unless table.description.nil?
            tables << entry
          end

          virtual_ctes = @schema.virtual_ctes.map do |vcte|
            v_hash = {
              "name" => vcte.name,
              "columns" => vcte.columns
            }
            v_hash["description"] = vcte.description unless vcte.description.nil?
            v_hash
          end

          commands = visible_commands_for_role(role).map do |cmd|
            {
              "name" => cmd.name,
              "description" => cmd.description,
              "requires_confirmation" => cmd.requires_confirmation?,
              "args" => cmd.args.map do |arg|
                arg_hash = {
                  "name" => arg.name,
                  "type" => arg.type.to_s,
                  "required" => arg.required?
                }
                arg_hash["description"] = arg.description unless arg.description.nil?
                arg_hash
              end
            }
          end

          tool_result({
            "role" => role,
            "tables" => tables,
            "virtual_ctes" => virtual_ctes,
            "commands" => commands
          }, is_error: false)
        end

        def call_query(arguments:, context:, role:, actor:, request_id:)
          sql = arguments["sql"]
          why = arguments["why"]

          if !sql.is_a?(String) || sql.strip.empty?
            return tool_result({ "status" => 400, "error" => "sql is required" }, is_error: true)
          end

          if !why.is_a?(String) || why.strip.empty?
            return tool_result({ "status" => 400, "error" => "why is required" }, is_error: true)
          end

          req = Core::QueryRequest.new(
            sql: sql,
            context: context,
            role: role,
            actor: actor,
            why: why,
            request_id: request_id
          )
          res = @engine.execute_query(req)

          if res.ok?
            tool_result({ "rows" => res.rows, "row_count" => res.rows.length }, is_error: false)
          else
            tool_result({ "status" => res.status, "error" => res.error }, is_error: true)
          end
        end

        def call_run_command(arguments:, context:, role:, actor:, request_id:)
          name = arguments["name"]
          args = arguments["args"]
          why = arguments["why"]
          confirmation_token = arguments["confirmation_token"]

          if !name.is_a?(String) || name.strip.empty?
            return tool_result({ "status" => 400, "error" => "name is required" }, is_error: true)
          end

          unless args.is_a?(Hash)
            return tool_result({ "status" => 400, "error" => "args must be an object" }, is_error: true)
          end

          if !why.is_a?(String) || why.strip.empty?
            return tool_result({ "status" => 400, "error" => "why is required" }, is_error: true)
          end

          req = Core::CommandRequest.new(
            name: name,
            args: args,
            context: context,
            role: role,
            actor: actor,
            why: why,
            request_id: request_id,
            confirmation_token: confirmation_token
          )
          res = @engine.execute_command(req)

          if res.ok?
            tool_result({ "status" => 200, "result" => res.result }, is_error: false)
          elsif res.confirmation_required?
            tool_result({
              "status" => 202,
              "confirmation_required" => true,
              "confirmation_token" => res.confirmation_token,
              "preview" => res.preview
            }, is_error: false)
          else
            tool_result({ "status" => res.status, "error" => res.error }, is_error: true)
          end
        end

        def visible_commands_for_role(role)
          return [] if @command_registry.nil?

          @command_registry.visible_for_role(role)
        end

        def tool_result(payload, is_error:)
          {
            "content" => [
              {
                "type" => "text",
                "text" => JSON.generate(payload)
              }
            ],
            "isError" => is_error
          }
        end

        def jsonrpc_result(id, result)
          {
            "jsonrpc" => "2.0",
            "id" => id,
            "result" => result
          }
        end

        def jsonrpc_error(id, code, message)
          {
            "jsonrpc" => "2.0",
            "id" => id,
            "error" => {
              "code" => code,
              "message" => message
            }
          }
        end
      end
    end
  end
end
