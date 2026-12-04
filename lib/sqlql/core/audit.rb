# frozen_string_literal: true

module SQLQL
  module Core
    class AuditEvent
      attr_reader :request_id, :kind, :actor, :why, :statement, :tables, :row_count, :duration_ms

      def initialize(request_id:, kind:, actor:, why:, statement:, tables: [], row_count: nil, duration_ms: nil)
        @request_id = request_id
        @kind = kind
        @actor = actor
        @why = why
        @statement = statement
        @tables = tables
        @row_count = row_count
        @duration_ms = duration_ms
      end

      def why_present?
        !@why.nil? && !@why.strip.empty?
      end

      def sql_correlation_comment
        "/* sqlql_req=#{@request_id} */"
      end
    end
  end
end
