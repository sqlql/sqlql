# frozen_string_literal: true

require_relative "parser"
require_relative "schema"

module SQLQL
  module Core
    class InferredField
      attr_reader :name, :pg_type

      def initialize(name:, pg_type:, nullable: false)
        @name = name.to_s
        @pg_type = pg_type.to_s
        @nullable = nullable
      end

      def nullable?
        @nullable
      end
    end

    class InferredResult
      attr_reader :fields

      def initialize(fields:)
        @fields = fields
      end

      def to_typescript(interface_name: "QueryRow")
        lines = []
        lines << "export interface #{interface_name} {"
        @fields.each do |field|
          ts_type = TypeInferrer.pg_to_typescript(field.pg_type)
          ts_type = "#{ts_type} | null" if field.nullable?
          lines << "  #{field.name}: #{ts_type};"
        end
        lines << "}"
        lines.join("\n")
      end

      def to_rbs(type_name: "query_row")
        lines = []
        lines << "type #{type_name} = {"
        @fields.each_with_index do |field, idx|
          rbs_type = TypeInferrer.pg_to_rbs(field.pg_type)
          rbs_type = "#{rbs_type}?" if field.nullable?
          comma = idx == @fields.length - 1 ? "" : ","
          lines << "  #{field.name}: #{rbs_type}#{comma}"
        end
        lines << "}"
        lines.join("\n")
      end
    end

    # Infers output field names and PostgreSQL/TypeScript/RBS types directly
    # from a SELECT query AST + Core::Schema (respecting role column visibility).
    class TypeInferrer
      def self.pg_to_typescript(pg_type)
        normalized = pg_type.to_s.strip.downcase
        if normalized.end_with?("[]")
          inner = pg_to_typescript(normalized[0, normalized.length - 2])
          return "#{inner}[]"
        end

        base = normalized.split("(").first.strip
        case base
        when "bigint", "int8", "integer", "int", "int4", "smallint", "int2",
             "double precision", "float8", "real", "float4", "numeric", "decimal"
          "number"
        when "boolean", "bool"
          "boolean"
        when "json", "jsonb"
          "Record<string, unknown>"
        when "text", "varchar", "character varying", "char", "uuid",
             "date", "timestamp", "timestamptz", "timestamp with time zone", "timestamp without time zone"
          "string"
        else
          "unknown"
        end
      end

      def self.pg_to_rbs(pg_type)
        normalized = pg_type.to_s.strip.downcase
        if normalized.end_with?("[]")
          inner = pg_to_rbs(normalized[0, normalized.length - 2])
          return "Array[#{inner}]"
        end

        base = normalized.split("(").first.strip
        case base
        when "bigint", "int8", "integer", "int", "int4", "smallint", "int2"
          "Integer"
        when "double precision", "float8", "real", "float4", "numeric", "decimal"
          "Float"
        when "boolean", "bool"
          "bool"
        when "json", "jsonb"
          "Hash[String, untyped]"
        when "text", "varchar", "character varying", "char", "uuid",
             "date", "timestamp", "timestamptz", "timestamp with time zone", "timestamp without time zone"
          "String"
        else
          "untyped"
        end
      end

      def initialize(schema:, parser: nil)
        @schema = schema
        @parser = parser
      end

      def infer(sql, role: nil, parsed_query: nil)
        parsed = parsed_query
        if parsed.nil?
          raise ArgumentError, "parser or parsed_query is required" if @parser.nil?

          parsed = @parser.parse(sql)
        end

        root = parsed.root
        return InferredResult.new(fields: []) if root.nil? || !root.select?

        aliases = {}
        ordered_tables = []
        root.table_refs.each do |ref|
          next if ref.schema_qualified?

          tname = ref.name.downcase
          next unless @schema.table?(tname)

          aliases[tname] = tname
          aliases[ref.alias_name.downcase] = tname unless ref.alias_name.nil?
          ordered_tables << tname unless ordered_tables.include?(tname)
        end

        fields = []
        col_counter = 0

        root.select_targets.each do |target|
          case target.kind
          when :star
            ordered_tables.each do |tname|
              append_visible_columns(fields, tname, role)
            end
          when :table_star
            resolved = aliases[target.table.to_s.downcase]
            append_visible_columns(fields, resolved, role) unless resolved.nil?
          when :column
            col_name = target.column.to_s
            out_name = target.alias_name || col_name
            pg_type = resolve_column_type(target.table, col_name, aliases, ordered_tables)
            fields << InferredField.new(name: out_name, pg_type: pg_type)
          when :func
            fname = target.func_name.to_s.downcase
            out_name = target.alias_name || (fname.empty? ? "column_#{col_counter += 1}" : fname)
            fields << InferredField.new(name: out_name, pg_type: infer_func_type(fname))
          when :literal
            out_name = target.alias_name || "column_#{col_counter += 1}"
            fields << InferredField.new(name: out_name, pg_type: target.literal_type || "unknown")
          else
            out_name = target.alias_name || "column_#{col_counter += 1}"
            fields << InferredField.new(name: out_name, pg_type: "unknown")
          end
        end

        InferredResult.new(fields: fields)
      end

      private

      def append_visible_columns(fields, table_name, role)
        table_cfg = @schema.fetch_table(table_name)
        return if table_cfg.nil?

        cols = table_cfg.visible_columns(role: role, label_policy: @schema.label_policy)
        cols.each do |col|
          fields << InferredField.new(name: col.name, pg_type: col.type || "unknown")
        end
      end

      def resolve_column_type(table_qualifier, col_name, aliases, ordered_tables)
        if !table_qualifier.nil?
          resolved = aliases[table_qualifier.downcase]
          return lookup_column_type(resolved, col_name) unless resolved.nil?
        else
          ordered_tables.each do |tname|
            found = lookup_column_type(tname, col_name)
            return found unless found.nil?
          end
        end
        "unknown"
      end

      def lookup_column_type(table_name, col_name)
        table_cfg = @schema.fetch_table(table_name)
        return nil if table_cfg.nil?

        target = col_name.downcase
        table_cfg.columns.each do |col|
          return col.type || "unknown" if col.name.downcase == target
        end
        nil
      end

      def infer_func_type(func_name)
        case func_name
        when "count"
          "bigint"
        when "sum"
          "numeric"
        when "avg"
          "double precision"
        when "bool_and", "bool_or"
          "boolean"
        when "now", "current_timestamp"
          "timestamptz"
        when "lower", "upper", "concat", "trim", "coalesce"
          "text"
        when "json_agg", "jsonb_agg", "json_build_object", "jsonb_build_object"
          "jsonb"
        else
          "unknown"
        end
      end
    end
  end
end
