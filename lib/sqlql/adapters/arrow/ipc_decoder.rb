# frozen_string_literal: true

require "date"
require_relative "types"
require_relative "flatbuffers"
require_relative "ipc_encoder"

module SQLQL
  module Adapters
    module Arrow
      # Lightweight decoded representation of an Arrow IPC stream or file.
      class DecodedBatch
        attr_reader :row_count, :columns

        def initialize(row_count:, columns:)
          @row_count = row_count
          @columns = columns
        end
      end

      class DecodedTable
        attr_reader :schema, :batches, :metadata

        def initialize(schema:, batches:, metadata: nil)
          @schema = schema
          @batches = batches
          @metadata = metadata
        end

        def row_count
          @batches.sum { |b| b.row_count }
        end

        def columns
          @schema.fields.each_with_index.map do |_field, col_idx|
            @batches.flat_map { |b| b.columns[col_idx] }
          end
        end

        def column(name)
          idx = @schema.field_names.index(name.to_s)
          return nil if idx.nil?

          @batches.flat_map { |b| b.columns[idx] }
        end

        def to_rows
          names = @schema.field_names
          rows = []
          @batches.each do |batch|
            i = 0
            while i < batch.row_count
              row = {}
              j = 0
              while j < names.length
                row[names[j]] = batch.columns[j][i]
                j += 1
              end
              rows << row
              i += 1
            end
          end
          rows
        end
      end

      # Pure-Ruby Apache Arrow IPC (V5) Stream and File decoder.
      #
      # max_rows / max_cells bound the whole input, because the byte size does
      # not: a Null column declares any length without carrying data. Pass nil
      # to lift a limit for trusted input.
      class IPCDecoder
        EPOCH_DATE = Temporal::EPOCH
        DEFAULT_MAX_ROWS = 1_000_000
        DEFAULT_MAX_CELLS = 10_000_000

        # RecordBatch table slots (Message.fbs)
        RECORD_BATCH_COMPRESSION_SLOT = 3

        FIXED_WIDTHS = {
          int16: 2, int32: 4, int64: 8, uint32: 4, float32: 4, float64: 8,
          date32: 4, time64_us: 8, timestamp_us: 8, decimal128: 16
        }.freeze

        def initialize(max_rows: DEFAULT_MAX_ROWS, max_cells: DEFAULT_MAX_CELLS)
          @max_rows = max_rows
          @max_cells = max_cells
          reset_totals
        end

        def decode_stream(bytes)
          reset_totals
          buf = bytes.b
          pos = 0
          schema = nil
          batches = []

          while pos < buf.bytesize
            msg, body, next_pos = read_encapsulated_message(buf, pos)
            break if msg.nil? # EOS

            pos = next_pos
            header_type = msg[:header_type]
            if header_type == IPCEncoder::MSG_HEADER_SCHEMA
              schema = parse_schema(msg[:reader], msg[:header_pos])
            elsif header_type == IPCEncoder::MSG_HEADER_RECORD_BATCH
              raise DecodeError, "RecordBatch received before Schema" if schema.nil?

              batches << parse_record_batch(schema, msg[:reader], msg[:header_pos], body)
            else
              raise DecodeError, "unsupported Arrow IPC message header type: #{header_type}"
            end
          end

          raise DecodeError, "Arrow IPC stream missing Schema message" if schema.nil?

          DecodedTable.new(schema: schema, batches: batches, metadata: schema.metadata)
        end

        def decode_file(bytes)
          reset_totals
          buf = bytes.b
          min_size = IPCEncoder::FILE_HEADER.bytesize + 4 + IPCEncoder::FILE_MAGIC.bytesize
          raise DecodeError, "truncated Arrow IPC file" if buf.bytesize < min_size
          unless buf.byteslice(0, 8) == IPCEncoder::FILE_HEADER
            raise DecodeError, "invalid Arrow IPC file header magic"
          end
          unless buf.byteslice(buf.bytesize - 6, 6) == IPCEncoder::FILE_MAGIC
            raise DecodeError, "invalid Arrow IPC file trailing magic"
          end

          footer_size = buf.byteslice(buf.bytesize - 10, 4).unpack1("l<")
          footer_start = buf.bytesize - 10 - footer_size
          raise DecodeError, "invalid Arrow IPC footer size" if footer_size <= 0 || footer_start < 8

          footer_bytes = buf.byteslice(footer_start, footer_size)
          reader = FlatBuffers::Reader.new(footer_bytes)
          footer_pos = reader.root_table

          schema_pos = reader.read_field_table(footer_pos, 1)
          raise DecodeError, "Arrow IPC footer missing schema" if schema_pos.nil?

          schema = parse_schema(reader, schema_pos)
          footer_meta = parse_key_values(reader, footer_pos, 4)

          block_positions = reader.read_vector_structs(footer_pos, 3, struct_size: 24)
          batches = block_positions.map do |bpos|
            offset = reader.read_int64(bpos)
            meta_len = reader.read_int32(bpos + 8)
            body_len = reader.read_int64(bpos + 16)

            msg, body, _next = read_encapsulated_message(buf, offset, expected_meta_len: meta_len, expected_body_len: body_len)
            raise DecodeError, "expected RecordBatch block at offset #{offset}" unless msg && msg[:header_type] == IPCEncoder::MSG_HEADER_RECORD_BATCH

            parse_record_batch(schema, msg[:reader], msg[:header_pos], body)
          end

          DecodedTable.new(schema: schema, batches: batches, metadata: footer_meta || schema.metadata)
        end

        private

        def reset_totals
          @total_rows = 0
          @total_cells = 0
        end

        def count_batch(row_count, column_count)
          raise DecodeError, "negative RecordBatch length" if row_count < 0

          @total_rows += row_count
          @total_cells += row_count * column_count
          raise DecodeError, "row limit exceeded (max_rows=#{@max_rows})" if !@max_rows.nil? && @total_rows > @max_rows
          raise DecodeError, "cell limit exceeded (max_cells=#{@max_cells})" if !@max_cells.nil? && @total_cells > @max_cells
        end

        def read_encapsulated_message(buf, pos, expected_meta_len: nil, expected_body_len: nil)
          raise DecodeError, "truncated message header at #{pos}" if pos + 8 > buf.bytesize

          continuation = buf.byteslice(pos, 4)
          raise DecodeError, "missing IPC continuation marker at #{pos}" unless continuation == IPCEncoder::CONTINUATION

          meta_size = buf.byteslice(pos + 4, 4).unpack1("l<")
          return [nil, nil, pos + 8] if meta_size == 0

          raise DecodeError, "negative metadata size" if meta_size < 0
          if expected_meta_len && (8 + meta_size) != expected_meta_len
            raise DecodeError, "block metaDataLength mismatch: expected #{expected_meta_len}, got #{8 + meta_size}"
          end

          fb_start = pos + 8
          fb_end = fb_start + meta_size
          raise DecodeError, "truncated message metadata" if fb_end > buf.bytesize

          fb_bytes = buf.byteslice(fb_start, meta_size)
          reader = FlatBuffers::Reader.new(fb_bytes)
          msg_pos = reader.root_table

          header_type = reader.read_field_uint8(msg_pos, 1, default: 0)
          header_pos = reader.read_field_table(msg_pos, 2)
          raise DecodeError, "message without header" if header_pos.nil?

          body_len = reader.read_field_int64(msg_pos, 3, default: 0)

          if expected_body_len && body_len != expected_body_len
            raise DecodeError, "block bodyLength mismatch: expected #{expected_body_len}, got #{body_len}"
          end

          raise DecodeError, "negative message body length" if body_len < 0

          body_end = fb_end + body_len
          raise DecodeError, "truncated message body" if body_end > buf.bytesize

          body = body_len > 0 ? buf.byteslice(fb_end, body_len) : "".b
          [{ reader: reader, header_type: header_type, header_pos: header_pos, body_len: body_len }, body, body_end]
        end

        def parse_schema(reader, schema_pos)
          field_positions = reader.read_vector_tables(schema_pos, 1)
          fields = field_positions.map do |fpos|
            name = reader.read_field_string(fpos, 0) || ""
            nullable = reader.read_bool(fpos, 1, default: false)
            type_enum = reader.read_field_uint8(fpos, 2, default: 0)
            type_pos = reader.read_field_table(fpos, 3)
            meta = parse_key_values(reader, fpos, 6)
            Field.new(name: name, type: parse_type(reader, type_enum, type_pos), nullable: nullable, metadata: meta)
          end
          schema_meta = parse_key_values(reader, schema_pos, 2)
          Schema.new(fields: fields, metadata: schema_meta)
        end

        def parse_key_values(reader, table_pos, slot)
          kv_positions = reader.read_vector_tables(table_pos, slot)
          return nil if kv_positions.empty?

          meta = {}
          kv_positions.each do |kvp|
            k = reader.read_field_string(kvp, 0)
            v = reader.read_field_string(kvp, 1)
            meta[k] = v unless k.nil?
          end
          meta
        end

        def parse_type(reader, type_enum, type_pos)
          case type_enum
          when IPCEncoder::TYPE_NULL
            Types::NULL
          when IPCEncoder::TYPE_BOOL
            Types::BOOL
          when IPCEncoder::TYPE_INT
            bw = reader.read_field_int32(type_pos, 0, default: 0)
            signed = reader.read_bool(type_pos, 1, default: false)
            if signed && bw == 16
              Types::INT16
            elsif signed && bw == 32
              Types::INT32
            elsif signed && bw == 64
              Types::INT64
            elsif !signed && bw == 32
              Types::UINT32
            else
              raise DecodeError, "unsupported Arrow Int(bitWidth=#{bw}, signed=#{signed})"
            end
          when IPCEncoder::TYPE_FLOATING_POINT
            prec = reader.read_field_int16(type_pos, 0, default: 0)
            case prec
            when IPCEncoder::PRECISION_SINGLE then Types::FLOAT32
            when IPCEncoder::PRECISION_DOUBLE then Types::FLOAT64
            else raise DecodeError, "unsupported FloatingPoint precision: #{prec}"
            end
          when IPCEncoder::TYPE_UTF8
            Types::UTF8
          when IPCEncoder::TYPE_BINARY
            Types::BINARY
          when IPCEncoder::TYPE_DATE
            unit = reader.read_field_int16(type_pos, 0, default: 1)
            raise DecodeError, "unsupported Date unit: #{unit}" unless unit == IPCEncoder::DATE_UNIT_DAY

            Types::DATE32
          when IPCEncoder::TYPE_TIME
            unit = reader.read_field_int16(type_pos, 0, default: 1)
            bw = reader.read_field_int32(type_pos, 1, default: 32)
            unless unit == IPCEncoder::TIME_UNIT_MICROSECOND && bw == 64
              raise DecodeError, "unsupported Time(unit=#{unit}, bitWidth=#{bw})"
            end

            Types::TIME64_US
          when IPCEncoder::TYPE_TIMESTAMP
            unit = reader.read_field_int16(type_pos, 0, default: 0)
            raise DecodeError, "unsupported Timestamp unit: #{unit}" unless unit == IPCEncoder::TIME_UNIT_MICROSECOND

            tz = reader.read_field_string(type_pos, 1)
            Types.timestamp_us(timezone: tz)
          when IPCEncoder::TYPE_DECIMAL
            precision = reader.read_field_int32(type_pos, 0, default: 0)
            scale = reader.read_field_int32(type_pos, 1, default: 0)
            bw = reader.read_field_int32(type_pos, 2, default: 128)
            raise DecodeError, "unsupported Decimal bitWidth: #{bw}" unless bw == 128

            Types.decimal128(precision, scale)
          else
            raise DecodeError, "unsupported Arrow Type enum: #{type_enum}"
          end
        end

        def parse_record_batch(schema, reader, rb_pos, body)
          unless reader.field_pos(rb_pos, RECORD_BATCH_COMPRESSION_SLOT).nil?
            raise DecodeError, "compressed Arrow RecordBatches are not supported"
          end

          row_count = reader.read_field_int64(rb_pos, 0, default: 0)
          count_batch(row_count, schema.fields.length)
          node_positions = reader.read_vector_structs(rb_pos, 1, struct_size: 16)
          buf_positions = reader.read_vector_structs(rb_pos, 2, struct_size: 16)

          if node_positions.length < schema.fields.length || buf_positions.length < expected_buffer_count(schema)
            raise DecodeError, "RecordBatch does not match the schema"
          end

          buf_idx = 0
          columns = schema.fields.each_with_index.map do |field, col_idx|
            npos = node_positions[col_idx]
            col_len = reader.read_int64(npos)
            null_count = reader.read_int64(npos + 8)
            raise DecodeError, "column length differs from RecordBatch length" unless col_len == row_count

            if field.type.kind == :null
              next Array.new(col_len, nil)
            end

            validity_buf = slice_buffer(reader, buf_positions[buf_idx], body)
            buf_idx += 1
            require_bytes(validity_buf, (col_len + 7) >> 3) unless null_count == 0 || validity_buf.empty?

            case field.type.kind
            when :bool
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_bool_column(validity_buf, null_count, data_buf, col_len)
            when :int16
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "s<", FIXED_WIDTHS.fetch(field.type.kind))
            when :int32
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "l<", FIXED_WIDTHS.fetch(field.type.kind))
            when :int64
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "q<", FIXED_WIDTHS.fetch(field.type.kind))
            when :uint32
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "V", FIXED_WIDTHS.fetch(field.type.kind))
            when :float32
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "e", FIXED_WIDTHS.fetch(field.type.kind))
            when :float64
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "E", FIXED_WIDTHS.fetch(field.type.kind))
            when :date32
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "l<", FIXED_WIDTHS.fetch(field.type.kind)).map { |d| d.nil? ? nil : EPOCH_DATE + d }
            when :time64_us
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "q<", FIXED_WIDTHS.fetch(field.type.kind))
            when :timestamp_us
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_fixed_column(validity_buf, null_count, data_buf, col_len, "q<", FIXED_WIDTHS.fetch(field.type.kind))
            when :decimal128
              data_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              buf_idx += 1
              decode_decimal128_column(validity_buf, null_count, data_buf, col_len, field.type.scale)
            when :utf8, :binary
              offsets_buf = slice_buffer(reader, buf_positions[buf_idx], body)
              data_buf = slice_buffer(reader, buf_positions[buf_idx + 1], body)
              buf_idx += 2
              decode_variable_column(validity_buf, null_count, offsets_buf, data_buf, col_len, utf8: field.type.kind == :utf8)
            else
              raise DecodeError, "unsupported column type: #{field.type.kind}"
            end
          end

          DecodedBatch.new(row_count: row_count, columns: columns)
        end

        def slice_buffer(reader, bpos, body)
          off = reader.read_int64(bpos)
          len = reader.read_int64(bpos + 8)
          return "".b if len == 0
          raise DecodeError, "buffer outside of message body" if off < 0 || len < 0 || off + len > body.bytesize

          body.byteslice(off, len)
        end

        def expected_buffer_count(schema)
          schema.fields.sum do |field|
            case field.type.kind
            when :null then 0
            when :utf8, :binary then 3
            else 2
            end
          end
        end

        def require_bytes(buf, size)
          raise DecodeError, "truncated column buffer" if buf.bytesize < size
        end

        def valid_at?(validity_buf, null_count, idx)
          return true if null_count == 0 || validity_buf.empty?

          (validity_buf.getbyte(idx >> 3) & (1 << (idx & 7))) != 0
        end

        def decode_bool_column(validity_buf, null_count, data_buf, len)
          require_bytes(data_buf, (len + 7) >> 3)
          Array.new(len) do |i|
            next nil unless valid_at?(validity_buf, null_count, i)

            (data_buf.getbyte(i >> 3) & (1 << (i & 7))) != 0
          end
        end

        def decode_fixed_column(validity_buf, null_count, data_buf, len, unpack_fmt, width)
          require_bytes(data_buf, len * width)
          raw = data_buf.unpack("#{unpack_fmt}#{len}")
          return raw if null_count == 0 || validity_buf.empty?

          Array.new(len) { |i| valid_at?(validity_buf, null_count, i) ? raw[i] : nil }
        end

        def decode_decimal128_column(validity_buf, null_count, data_buf, len, scale)
          require_bytes(data_buf, len * FIXED_WIDTHS.fetch(:decimal128))
          Array.new(len) do |i|
            next nil unless valid_at?(validity_buf, null_count, i)

            low, high = data_buf.byteslice(i * 16, 16).unpack("Q<Q<")
            u = low | (high << 64)
            signed = u >= (1 << 127) ? u - (1 << 128) : u
            format_decimal(signed, scale)
          end
        end

        def format_decimal(unscaled, scale)
          return unscaled.to_s if scale == 0

          neg = unscaled < 0
          digits = unscaled.abs.to_s.rjust(scale + 1, "0")
          split_at = digits.length - scale
          "#{neg ? '-' : ''}#{digits[0, split_at]}.#{digits[split_at, scale]}"
        end

        def decode_variable_column(validity_buf, null_count, offsets_buf, data_buf, len, utf8:)
          return [] if len == 0

          require_bytes(offsets_buf, (len + 1) * 4)
          offsets = offsets_buf.unpack("l<#{len + 1}")
          Array.new(len) do |i|
            next nil unless valid_at?(validity_buf, null_count, i)

            start_off = offsets[i]
            byte_len = offsets[i + 1] - start_off
            if start_off < 0 || byte_len < 0 || start_off + byte_len > data_buf.bytesize
              raise DecodeError, "value offsets outside of data buffer"
            end

            slice = data_buf.byteslice(start_off, byte_len)
            utf8 ? slice.force_encoding(Encoding::UTF_8) : slice
          end
        end
      end
    end
  end
end
