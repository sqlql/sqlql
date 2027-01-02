# frozen_string_literal: true

module SQLQL
  module Core
    # Column metadata for tabular (non-JSON_AGG) query results.
    class TabularColumn
      attr_reader :name, :pg_type, :pg_oid, :pg_mod

      def initialize(name:, pg_type: "unknown", pg_oid: nil, pg_mod: nil, nullable: true)
        @name = name.to_s
        @pg_type = pg_type.nil? ? "unknown" : pg_type.to_s
        @pg_oid = pg_oid
        @pg_mod = pg_mod
        @nullable = nullable
      end

      def nullable?
        @nullable
      end
    end

    # Column-oriented query result with explicit column metadata and values.
    # `column_values[col_index][row_index]` stores values per column so columnar
    # serializers (such as Apache Arrow IPC) avoid per-row Hash allocation.
    class TabularResult
      attr_reader :columns, :column_values, :row_count

      def initialize(columns:, column_values:, row_count: nil)
        @columns = columns
        @column_values = column_values
        @row_count = if !row_count.nil?
          row_count
        elsif !column_values.empty?
          column_values[0].length
        else
          0
        end
      end

      def self.from_rows(rows, inferred_fields: [])
        columns = []
        known_names = []

        inferred_fields.each do |field|
          columns << TabularColumn.new(
            name: field.name,
            pg_type: field.pg_type,
            nullable: true
          )
          known_names << field.name
        end

        if !rows.empty?
          first_row = rows[0]
          if first_row.is_a?(Hash)
            first_row.each_key do |k|
              name = k.to_s
              unless known_names.include?(name)
                columns << TabularColumn.new(name: name, pg_type: "unknown", nullable: true)
                known_names << name
              end
            end
          end
        end

        col_values = columns.map do |col|
          symbol = col.name.to_sym
          values = []
          rows.each do |row|
            values << if row.is_a?(Hash)
              row.key?(col.name) ? row[col.name] : row[symbol]
            end
          end
          values
        end

        new(columns: columns, column_values: col_values, row_count: rows.length)
      end

      def to_rows
        rows = []
        i = 0
        while i < @row_count
          row = {}
          j = 0
          while j < @columns.length
            row[@columns[j].name] = @column_values[j][i]
            j += 1
          end
          rows << row
          i += 1
        end
        rows
      end
    end
  end
end
