# frozen_string_literal: true

require_relative "quoting"
require_relative "schema"

module SQLQL
  module Core
    class CTEBuilder
      class NoVisibleColumnsError < StandardError; end

      def initialize(schema:, context:, role: nil, max_rows: nil, parser: nil)
        @schema = schema
        @context = context
        @role = role
        @max_rows = max_rows
        @parser = parser
      end

      def build(sql, parsed_query: nil, correlation_comment: nil)
        build_wrapped(sql, parsed_query: parsed_query, correlation_comment: correlation_comment, wrap_json: true)
      end

      # Build CTE-sandboxed SQL without `SELECT JSON_AGG(t)` so tabular/columnar
      # executors (e.g. Apache Arrow) can read typed columns directly from PostgreSQL.
      def build_tabular(sql, parsed_query: nil, correlation_comment: nil)
        build_wrapped(sql, parsed_query: parsed_query, correlation_comment: correlation_comment, wrap_json: false)
      end

      private

      def build_wrapped(sql, parsed_query:, correlation_comment:, wrap_json:)
        parsed = parsed_query
        if parsed.nil?
          raise ArgumentError, "parser or parsed_query is required" if @parser.nil?

          parsed = @parser.parse(sql)
        end

        all_names = collect_all_table_names(parsed.root)

        cte_parts = []
        all_names.each do |name|
          if @schema.virtual_cte?(name)
            cte_parts << build_virtual_cte(name)
          elsif @schema.table?(name)
            cte_parts << build_table_cte(name)
          end
        end

        ctes = cte_parts.join(", ")

        wrapped = if wrap_json
          inner = if @max_rows
            "SELECT * FROM (#{sql}) __sqlql_user_query LIMIT #{@max_rows + 1}"
          else
            sql
          end
          if ctes.empty?
            "SELECT JSON_AGG(t) FROM (#{inner}) t"
          else
            "WITH #{ctes} SELECT JSON_AGG(t) FROM (#{inner}) t"
          end
        else
          # Always wrap in a subquery so user CTEs (`WITH ...`) never clash with sandbox CTEs.
          inner = if @max_rows
            "SELECT * FROM (#{sql}) __sqlql_user_query LIMIT #{@max_rows + 1}"
          else
            "SELECT * FROM (#{sql}) __sqlql_user_query"
          end
          if ctes.empty?
            inner
          else
            "WITH #{ctes} #{inner}"
          end
        end

        if !correlation_comment.nil? && !correlation_comment.empty?
          "#{correlation_comment} #{wrapped}"
        else
          wrapped
        end
      end

      # Collect all non-schema-qualified TableRef names anywhere in the query
      # (including inside user CTEs) so even shadowed table names get protected upstream.
      def collect_all_table_names(node)
        names = []
        return names if node.nil?

        walk_table_names(node, names)
        names
      end

      def walk_table_names(node, names)
        node.table_refs.each do |ref|
          next if ref.schema_qualified?

          tname = ref.name.downcase
          names << tname unless names.include?(tname)
        end
        node.cte_defs.each do |cte_def|
          walk_table_names(cte_def.query, names) unless cte_def.query.nil?
        end
        node.children.each do |child|
          walk_table_names(child, names)
        end
      end

      def build_virtual_cte(name)
        vcte = @schema.fetch_virtual_cte(name)
        body_sql = vcte.build_sql(@context)
        %("#{vcte.name}" AS (#{body_sql}))
      end

      def build_table_cte(name)
        table_cfg = @schema.fetch_table(name)
        cols = table_cfg.visible_columns(role: @role, label_policy: @schema.label_policy)
        if cols.empty?
          raise NoVisibleColumnsError, "no visible columns for table '#{table_cfg.name}' under role '#{@role}'"
        end

        column_list = cols.map { |c| c.name }.join(", ")
        source = "#{table_cfg.raw_schema}.#{table_cfg.name}"

        if table_cfg.policy
          where_clause = table_cfg.policy.call(@context, Quoting)
          %("#{table_cfg.name}" AS (SELECT #{column_list} FROM #{source} WHERE #{where_clause}))
        else
          %("#{table_cfg.name}" AS (SELECT #{column_list} FROM #{source}))
        end
      end
    end
  end
end
