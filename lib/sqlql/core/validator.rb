# frozen_string_literal: true

require_relative "parser"

module SQLQL
  module Core
    class ValidationResult
      attr_reader :error, :referenced_tables, :parsed_query

      def initialize(valid:, error: nil, referenced_tables: [], parsed_query: nil)
        @valid = valid
        @error = error
        @referenced_tables = referenced_tables
        @parsed_query = parsed_query
      end

      def valid?
        @valid
      end
    end

    class Validator
      def initialize(allowed_tables:, parser:)
        @allowed_tables = allowed_tables.map { |t| t.to_s.downcase }
        @parser = parser
      end

      def validate(sql)
        if sql.nil? || sql.strip.empty?
          return ValidationResult.new(valid: false, error: "empty query")
        end

        parsed = begin
          @parser.parse(sql)
        rescue Parser::ParseError => e
          return ValidationResult.new(valid: false, error: "parse error: #{e.message}")
        end

        if parsed.statement_count > 1
          return ValidationResult.new(valid: false, error: "multiple statements are not allowed")
        end

        root = parsed.root
        if root.nil? || !root.select?
          return ValidationResult.new(valid: false, error: "only SELECT statements are allowed")
        end

        if contains_non_select_in_cte?(root)
          return ValidationResult.new(
            valid: false,
            error: "only SELECT statements are allowed in CTE (mutation queries are not allowed)"
          )
        end

        refs = collect_table_refs(root, [])

        schema_qualified = []
        refs.each do |ref|
          if ref.schema_qualified?
            schema_qualified << "#{ref.schema}.#{ref.name}"
          end
        end
        unless schema_qualified.empty?
          return ValidationResult.new(
            valid: false,
            error: "schema-qualified table references are not allowed: #{schema_qualified.join(', ')}"
          )
        end

        referenced = []
        refs.each do |ref|
          name = ref.name.downcase
          referenced << name unless referenced.include?(name)
        end

        disallowed = referenced.reject { |t| @allowed_tables.include?(t) }
        unless disallowed.empty?
          return ValidationResult.new(
            valid: false,
            error: "table not allowed: #{disallowed.join(', ')}"
          )
        end

        ValidationResult.new(
          valid: true,
          error: nil,
          referenced_tables: referenced,
          parsed_query: parsed
        )
      end

      private

      def contains_non_select_in_cte?(node)
        node.cte_defs.each do |cte_def|
          return true if cte_def.query.nil? || !cte_def.query.select?
          return true if contains_non_select_in_cte?(cte_def.query)
        end
        node.children.each do |child|
          return true if contains_non_select_in_cte?(child)
        end
        false
      end

      # Collect physical table references while tracking CTE scope per SelectStmt.
      # A CTE name only exempts references inside the scope where PostgreSQL resolves it.
      def collect_table_refs(node, outer_scope)
        refs = []
        body_scope = outer_scope.dup

        if node.recursive_cte?
          node.cte_defs.each do |cte_def|
            body_scope << cte_def.name.downcase
          end
          node.cte_defs.each do |cte_def|
            refs.concat(collect_table_refs(cte_def.query, body_scope)) unless cte_def.query.nil?
          end
        else
          # Non-recursive WITH: each CTE can reference outer CTEs and earlier sibling CTEs,
          # but NOT itself (a self-reference resolves to a physical table).
          progressive_scope = outer_scope.dup
          node.cte_defs.each do |cte_def|
            refs.concat(collect_table_refs(cte_def.query, progressive_scope)) unless cte_def.query.nil?
            name = cte_def.name.downcase
            progressive_scope << name
            body_scope << name
          end
        end

        node.table_refs.each do |ref|
          if ref.schema_qualified?
            refs << ref
          elsif !body_scope.include?(ref.name.downcase)
            refs << ref
          end
        end

        node.children.each do |child|
          refs.concat(collect_table_refs(child, body_scope))
        end

        refs
      end
    end
  end
end
