# frozen_string_literal: true

require "date"
require "json"
require_relative "temporal"

module SQLQL
  module Adapters
    module Arrow
      # Arrow logical data type descriptor.
      class DataType
        attr_reader :kind, :timezone, :precision, :scale

        def initialize(kind:, timezone: nil, precision: nil, scale: nil)
          @kind = kind
          @timezone = timezone
          @precision = precision
          @scale = scale
        end

        def ==(other)
          other.is_a?(DataType) &&
            @kind == other.kind &&
            @timezone == other.timezone &&
            @precision == other.precision &&
            @scale == other.scale
        end
        alias eql? ==

        def hash
          [@kind, @timezone, @precision, @scale].hash
        end

        def to_s
          case @kind
          when :timestamp_us
            @timezone ? "timestamp[us, tz=#{@timezone}]" : "timestamp[us]"
          when :decimal128
            "decimal128(#{@precision}, #{@scale})"
          else
            @kind.to_s
          end
        end
      end

      class Field
        attr_reader :name, :type, :metadata

        def initialize(name:, type:, nullable: true, metadata: nil)
          @name = name.to_s
          @type = type
          @nullable = nullable
          @metadata = metadata && !metadata.empty? ? metadata : nil
        end

        def nullable?
          @nullable
        end
      end

      class Schema
        attr_reader :fields, :metadata

        def initialize(fields:, metadata: nil)
          @fields = fields
          @metadata = metadata && !metadata.empty? ? metadata : nil
        end

        def field_names
          @fields.map { |f| f.name }
        end
      end

      module Types
        NULL = DataType.new(kind: :null).freeze
        BOOL = DataType.new(kind: :bool).freeze
        INT16 = DataType.new(kind: :int16).freeze
        INT32 = DataType.new(kind: :int32).freeze
        INT64 = DataType.new(kind: :int64).freeze
        UINT32 = DataType.new(kind: :uint32).freeze
        FLOAT32 = DataType.new(kind: :float32).freeze
        FLOAT64 = DataType.new(kind: :float64).freeze
        UTF8 = DataType.new(kind: :utf8).freeze
        BINARY = DataType.new(kind: :binary).freeze
        DATE32 = DataType.new(kind: :date32).freeze
        TIME64_US = DataType.new(kind: :time64_us).freeze
        TIMESTAMP_US = DataType.new(kind: :timestamp_us, timezone: nil).freeze
        TIMESTAMP_US_UTC = DataType.new(kind: :timestamp_us, timezone: "UTC").freeze

        INT64_MIN = -(1 << 63)
        INT64_MAX = (1 << 63) - 1
        NUMERIC_NON_FINITE = %w[nan infinity +infinity -infinity inf +inf -inf].freeze

        def self.decimal128(precision, scale)
          DataType.new(kind: :decimal128, precision: precision, scale: scale)
        end

        def self.timestamp_us(timezone: nil)
          return TIMESTAMP_US if timezone.nil?
          return TIMESTAMP_US_UTC if timezone == "UTC"

          DataType.new(kind: :timestamp_us, timezone: timezone.to_s)
        end

        # Build an Arrow::Schema from a Core::TabularResult.
        def self.schema_from_tabular(tabular, metadata: nil)
          fields = tabular.columns.each_with_index.map do |col, idx|
            values = tabular.column_values[idx] || []
            field_from_tabular_column(col, values: values)
          end
          Schema.new(fields: fields, metadata: metadata)
        end

        def self.field_from_tabular_column(col, values: [])
          pg_type = normalize_pg_type(col.pg_type)
          field_meta = nil

          type = case pg_type
          when "bool", "boolean"
            BOOL
          when "int2", "smallint"
            INT16
          when "int4", "integer", "int"
            INT32
          when "int8", "bigint"
            INT64
          when "oid"
            UINT32
          when "float4", "real"
            FLOAT32
          when "float8", "double precision"
            FLOAT64
          when "bytea"
            BINARY
          when "date"
            DATE32
          when "time", "time without time zone"
            TIME64_US
          when "timestamp", "timestamp without time zone"
            TIMESTAMP_US
          when "timestamptz", "timestamp with time zone"
            TIMESTAMP_US_UTC
          when "numeric", "decimal"
            resolve_numeric_type(col, values)
          when "uuid"
            field_meta = { "sqlql.pg_type" => "uuid" }
            UTF8
          when "json", "jsonb"
            field_meta = { "sqlql.pg_type" => pg_type }
            UTF8
          when "text", "varchar", "character varying", "bpchar", "char", "character", "name"
            UTF8
          when "unknown", ""
            if col.pg_oid.nil?
              infer_from_values(values)
            else
              field_meta = { "sqlql.pg_type" => "unknown", "sqlql.pg_oid" => col.pg_oid.to_s }
              UTF8
            end
          else
            field_meta = { "sqlql.pg_type" => pg_type }
            UTF8
          end

          if [:date32, :time64_us, :timestamp_us].include?(type.kind) &&
              values.any? { |v| !v.nil? && Temporal.convert(type.kind, v).nil? }
            type = UTF8
            field_meta = { "sqlql.pg_type" => pg_type }
          end

          if type == UTF8 && (pg_type == "numeric" || pg_type == "decimal")
            field_meta = { "sqlql.pg_type" => "numeric" }
          end

          Field.new(
            name: col.name,
            type: type,
            nullable: col.nullable?,
            metadata: field_meta
          )
        end

        def self.normalize_pg_type(raw)
          str = raw.to_s.strip.downcase
          return str if str.empty? || str.end_with?("[]")

          str.split("(").first.strip
        end

        # Decode PostgreSQL numeric typmod into Arrow Decimal128(p, s) when bounded
        # and finite; otherwise preserve exact text via Utf8.
        def self.resolve_numeric_type(col, values)
          precision, scale = decode_numeric_typmod(col.pg_mod)
          if precision.nil? && col.pg_type.to_s.include?("(")
            precision, scale = parse_numeric_type_string(col.pg_type)
          end

          if !precision.nil? && precision >= 1 && precision <= 38 && !scale.nil? && scale >= 0 && scale <= precision
            has_non_finite = values.any? do |v|
              next false if v.nil?

              if v.is_a?(Float)
                !v.finite?
              else
                NUMERIC_NON_FINITE.include?(v.to_s.strip.downcase)
              end
            end
            return decimal128(precision, scale) unless has_non_finite
          end

          UTF8
        end

        def self.decode_numeric_typmod(pg_mod)
          return [nil, nil] unless pg_mod.is_a?(Integer) && pg_mod > 4

          adjusted = pg_mod - 4
          precision = (adjusted >> 16) & 0xFFFF
          raw_scale = adjusted & 0xFFFF
          scale = raw_scale >= 0x8000 ? raw_scale - 0x10000 : raw_scale
          [precision, scale]
        end

        def self.parse_numeric_type_string(pg_type)
          m = /\A(?:numeric|decimal)\s*\(\s*(\d+)\s*(?:,\s*(-?\d+)\s*)?\)\z/i.match(pg_type.to_s.strip)
          return [nil, nil] unless m

          [m[1].to_i, m[2] ? m[2].to_i : 0]
        end

        def self.infer_from_values(values)
          non_nil = values.compact
          return UTF8 if non_nil.empty?

          return BOOL if non_nil.all? { |v| v == true || v == false }

          if non_nil.all? { |v| v.is_a?(Integer) && v >= INT64_MIN && v <= INT64_MAX }
            return INT64
          end

          if non_nil.all? { |v| v.is_a?(Integer) || v.is_a?(Float) }
            return FLOAT64
          end

          return DATE32 if non_nil.all? { |v| v.is_a?(Date) && !v.is_a?(DateTime) }
          return TIMESTAMP_US_UTC if non_nil.all? { |v| v.is_a?(Time) }
          return BINARY if non_nil.all? { |v| v.is_a?(String) && v.encoding == Encoding::ASCII_8BIT }

          UTF8
        end
      end
    end
  end
end
