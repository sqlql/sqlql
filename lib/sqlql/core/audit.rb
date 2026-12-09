# frozen_string_literal: true

module SQLQL
  module Core
    class AuditEvent
      attr_reader :request_id, :kind, :actor, :acting_for, :why, :statement, :tables, :row_count, :duration_ms

      def initialize(request_id:, kind:, actor:, why:, statement:, tables: [], row_count: nil, duration_ms: nil, acting_for: nil)
        @request_id = request_id
        @kind = kind
        @actor = actor
        @acting_for = acting_for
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
        safe_id = sanitize_request_id(@request_id)
        "/* sqlql_req=#{safe_id} */"
      end

      private

      def sanitize_request_id(raw)
        str = raw.to_s
        out = +""
        str.each_char do |ch|
          if (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch == "-" || ch == "_"
            out << ch
          end
        end
        out.empty? ? "unknown" : out
      end
    end
  end
end
