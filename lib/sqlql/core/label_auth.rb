# frozen_string_literal: true

require_relative "schema"

module SQLQL
  module Core
    class LabelViolation
      attr_reader :table, :column, :label

      def initialize(table:, column:, label:)
        @table = table
        @column = column
        @label = label
      end
    end

    class AuthorizationResult
      attr_reader :error, :violations

      def initialize(authorized:, error: nil, violations: [])
        @authorized = authorized
        @error = error
        @violations = violations
      end

      def authorized?
        @authorized
      end
    end

    class LabelAuth
      def initialize(schema:)
        @schema = schema
      end

      def authorize(parsed_query, role:)
        policy = @schema.label_policy
        return AuthorizationResult.new(authorized: true) if policy.nil?

        unless policy.role_exists?(role)
          return AuthorizationResult.new(authorized: false, error: "unknown role: #{role}")
        end

        violations = []
        check_node(parsed_query.root, role, policy, violations) unless parsed_query.root.nil?

        if violations.empty?
          AuthorizationResult.new(authorized: true)
        else
          details = violations.map { |v| "#{v.table}.#{v.column} (#{v.label})" }.join(", ")
          AuthorizationResult.new(
            authorized: false,
            error: "role '#{role}' is not authorized to access columns: #{details}",
            violations: violations
          )
        end
      end

      private

      def check_node(node, role, policy, violations)
        aliases = {}
        candidate_tables = []

        node.table_refs.each do |ref|
          next if ref.schema_qualified?

          tname = ref.name.downcase
          if @schema.table?(tname)
            aliases[tname] = tname
            aliases[ref.alias_name.downcase] = tname unless ref.alias_name.nil?
            candidate_tables << tname unless candidate_tables.include?(tname)
          end
        end

        node.column_refs.each do |cref|
          if !cref.table.nil?
            resolved_table = aliases[cref.table.downcase]
            next if resolved_table.nil?

            check_column(resolved_table, cref.column, role, policy, violations)
          else
            candidate_tables.each do |tname|
              check_column(tname, cref.column, role, policy, violations)
            end
          end
        end

        node.cte_defs.each do |cte_def|
          check_node(cte_def.query, role, policy, violations) unless cte_def.query.nil?
        end

        node.children.each do |child|
          check_node(child, role, policy, violations)
        end
      end

      def check_column(table_name, column_name, role, policy, violations)
        table_cfg = @schema.fetch_table(table_name)
        return if table_cfg.nil?

        label = table_cfg.column_label(column_name)
        return if label.nil?
        return if policy.allowed?(label, role: role)

        already = violations.any? { |v| v.table == table_name && v.column == column_name.downcase }
        return if already

        violations << LabelViolation.new(table: table_name, column: column_name.downcase, label: label)
      end
    end
  end
end
