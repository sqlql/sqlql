# frozen_string_literal: true

require_relative "server"

module SQLQL
  module Adapters
    module MCP
      # Line-delimited JSON-RPC 2.0 stdio transport for local MCP clients
      # (Claude Desktop, Cursor, Antigravity, Codex, etc.).
      class StdioTransport
        def initialize(server:, input: $stdin, output: $stdout, context: {}, role: nil, actor: "mcp:stdio")
          @server = server
          @input = input
          @output = output
          @context = context
          @role = role
          @actor = actor
        end

        def run
          processed = 0
          @input.each_line do |line|
            stripped = line.strip
            next if stripped.empty?

            response = @server.handle_json(
              stripped,
              context: @context,
              role: @role,
              actor: @actor
            )
            processed += 1
            next if response.nil?

            @output.puts(response)
            @output.flush if @output.respond_to?(:flush)
          end
          processed
        end
      end
    end
  end
end
