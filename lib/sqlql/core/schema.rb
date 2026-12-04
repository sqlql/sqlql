# frozen_string_literal: true

module SQLQL
  module Core
    class ColumnSpec
      attr_reader :name, :label

      def initialize(name:, label: :public)
        @name = name.to_s
        @label = label
      end
    end

    class TableConfig
      attr_reader :name, :columns, :policy, :raw_schema

      def initialize(name:, columns:, policy: nil, raw_schema: "public")
        @name = name.to_s
        @columns = columns
        @policy = policy
        @raw_schema = raw_schema
      end

      def column_names
        @columns.map { |col| col.is_a?(ColumnSpec) ? col.name : col.to_s }
      end
    end
  end
end
