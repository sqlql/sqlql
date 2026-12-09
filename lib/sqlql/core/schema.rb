# frozen_string_literal: true

module SQLQL
  module Core
    class LabelPolicy
      DEFAULT_LEVELS = {
        public: 0,
        internal: 1,
        confidential: 2,
        pii: 3
      }.freeze

      attr_reader :levels, :roles

      def initialize(roles:, levels: DEFAULT_LEVELS)
        @levels = levels
        @roles = {}
        roles.each do |role_name, max_label|
          @roles[role_name.to_s] = max_label
        end
      end

      def role_exists?(role)
        @roles.key?(role.to_s)
      end

      def allowed?(label, role:)
        max_label = @roles[role.to_s]
        return false if max_label.nil?

        label_level = @levels[label]
        role_level = @levels[max_label]
        return false if label_level.nil? || role_level.nil?

        label_level <= role_level
      end
    end

    class ColumnSpec
      attr_reader :name, :label, :type, :description

      def initialize(name:, label: :public, type: nil, description: nil)
        @name = name.to_s
        @label = label
        @type = type
        @description = description
      end
    end

    class VirtualCTE
      attr_reader :name, :builder, :columns, :description

      def initialize(name:, builder:, columns: [], description: nil)
        @name = name.to_s
        @builder = builder
        @columns = columns.map { |c| c.to_s }
        @description = description
      end

      def build_sql(context)
        @builder.call(context, Quoting)
      end
    end

    class TableConfig
      attr_reader :name, :columns, :policy, :raw_schema, :description

      def initialize(name:, columns:, policy: nil, raw_schema: "public", description: nil)
        @name = name.to_s
        @columns = columns.map do |col|
          col.is_a?(ColumnSpec) ? col : ColumnSpec.new(name: col)
        end
        @policy = policy
        @raw_schema = raw_schema
        @description = description
      end

      def column_names
        @columns.map { |col| col.name }
      end

      def visible_columns(role: nil, label_policy: nil)
        return @columns if role.nil? || label_policy.nil?

        @columns.select { |col| label_policy.allowed?(col.label, role: role) }
      end

      def column_label(column_name)
        target = column_name.to_s.downcase
        @columns.each do |col|
          return col.label if col.name.downcase == target
        end
        nil
      end
    end

    class Schema
      attr_reader :label_policy

      def initialize(tables:, label_policy: nil, virtual_ctes: [])
        @tables = {}
        tables.each do |table|
          @tables[table.name.downcase] = table
        end
        @virtual_ctes = {}
        virtual_ctes.each do |vcte|
          @virtual_ctes[vcte.name.downcase] = vcte
        end
        @label_policy = label_policy
      end

      def table_names
        @tables.keys + @virtual_ctes.keys
      end

      def tables
        @tables.values
      end

      def virtual_ctes
        @virtual_ctes.values
      end

      def table?(name)
        @tables.key?(name.to_s.downcase)
      end

      def fetch_table(name)
        @tables[name.to_s.downcase]
      end

      def virtual_cte?(name)
        @virtual_ctes.key?(name.to_s.downcase)
      end

      def fetch_virtual_cte(name)
        @virtual_ctes[name.to_s.downcase]
      end
    end
  end
end
