# frozen_string_literal: true

require "date"
require "json"
require_relative "types"
require_relative "flatbuffers"

module SQLQL
  module Adapters
    module Arrow
      # Pure-Ruby Apache Arrow IPC (MetadataVersion::V5) encoder supporting both:
      #   - Arrow IPC Streaming format (`application/vnd.apache.arrow.stream`)
      #   - Arrow IPC File / Feather v2 format (`application/vnd.apache.arrow.file`)
      class IPCEncoder
        DEFAULT_BATCH_SIZE = 65_536

        CONTINUATION = "\xFF\xFF\xFF\xFF".b
        EOS_MARKER = "\xFF\xFF\xFF\xFF\x00\x00\x00\x00".b
        FILE_MAGIC = "ARROW1".b
        FILE_HEADER = "ARROW1\x00\x00".b

        METADATA_VERSION_V5 = 4
        ENDIANNESS_LITTLE = 0

        # MessageHeader union discriminants (Message.fbs)
        MSG_HEADER_SCHEMA = 1
        MSG_HEADER_RECORD_BATCH = 3

        # Type union discriminants (Schema.fbs)
        TYPE_NULL = 1
        TYPE_INT = 2
        TYPE_FLOATING_POINT = 3
        TYPE_BINARY = 4
        TYPE_UTF8 = 5
        TYPE_BOOL = 6
        TYPE_DECIMAL = 7
        TYPE_DATE = 8
        TYPE_TIME = 9
        TYPE_TIMESTAMP = 10

        PRECISION_SINGLE = 1
        PRECISION_DOUBLE = 2
        DATE_UNIT_DAY = 0
        TIME_UNIT_MICROSECOND = 2

        EPOCH_DATE = Date.new(1970, 1, 1)
        MAX_INT32_BYTES = 0x7FFF_FFFF

        TIMESTAMP_RE = /\A(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:(Z|z)|([+-])(\d{2})(?::?(\d{2})(?::?(\d{2}))?)?)?\z/
        TIME_RE = /\A(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\z/
        DECIMAL_RE = /\A([+-])?(\d+)(?:\.(\d+))?\z/

        def initialize(batch_size: DEFAULT_BATCH_SIZE)
          unless batch_size.is_a?(Integer) && batch_size > 0
            raise ArgumentError, "batch_size must be a positive Integer"
          end

          @batch_size = batch_size
        end

        def encode_stream(tabular, metadata: nil)
          schema = Types.schema_from_tabular(tabular, metadata: metadata)
          out = +"".b
          out << encapsulate_message(build_schema_message(schema))

          each_batch_range(tabular.row_count) do |start_idx, batch_len|
            header_fb, body = build_record_batch_message(schema, tabular, start_idx, batch_len)
            out << encapsulate_message(header_fb, body)
          end

          out << EOS_MARKER
          out
        end

        def encode_file(tabular, metadata: nil)
          schema = Types.schema_from_tabular(tabular, metadata: metadata)
          out = +"".b
          out << FILE_HEADER
          out << encapsulate_message(build_schema_message(schema))

          blocks = []
          each_batch_range(tabular.row_count) do |start_idx, batch_len|
            block_offset = out.bytesize
            header_fb, body = build_record_batch_message(schema, tabular, start_idx, batch_len)
            enc_header = encapsulate_header(header_fb)
            out << enc_header
            out << body
            blocks << [block_offset, enc_header.bytesize, body.bytesize]
          end

          out << EOS_MARKER

          footer_fb = build_footer(schema, blocks, metadata: metadata)
          out << footer_fb
          out << [footer_fb.bytesize].pack("l<")
          out << FILE_MAGIC
          out
        end

        private

        def each_batch_range(row_count)
          return if row_count <= 0

          offset = 0
          while offset < row_count
            len = row_count - offset
            len = @batch_size if len > @batch_size
            yield offset, len
            offset += len
          end
        end

        def encapsulate_header(flatbuffer_bytes)
          padded_len = align8(flatbuffer_bytes.bytesize)
          pad = padded_len - flatbuffer_bytes.bytesize
          buf = +"".b
          buf << CONTINUATION
          buf << [padded_len].pack("l<")
          buf << flatbuffer_bytes
          buf << ("\x00".b * pad) if pad > 0
          buf
        end

        def encapsulate_message(flatbuffer_bytes, body = nil)
          buf = encapsulate_header(flatbuffer_bytes)
          buf << body if body && !body.empty?
          buf
        end

        def align8(n)
          (n + 7) & ~7
        end

        def build_schema_message(schema)
          fb = FlatBuffers::Builder.new
          schema_off = write_schema_table(fb, schema)

          fb.start_table(5)
          fb.add_int16(0, METADATA_VERSION_V5, force: true)
          fb.add_uint8(1, MSG_HEADER_SCHEMA, force: true)
          fb.add_offset(2, schema_off)
          fb.add_int64(3, 0, force: true)
          msg_off = fb.end_table
          fb.finish(msg_off, align: 8)
        end

        def build_record_batch_message(schema, tabular, start_idx, batch_len)
          nodes = []
          buffers = []
          body_parts = []
          body_offset = 0

          schema.fields.each_with_index do |field, col_idx|
            col_values = tabular.column_values[col_idx] || []
            slice = start_idx == 0 && batch_len == col_values.length ? col_values : col_values[start_idx, batch_len]
            null_count, raw_buffers = encode_column(field.type, slice, batch_len)

            nodes << [batch_len, null_count].pack("q<q<")
            raw_buffers.each do |raw_buf|
              len = raw_buf.bytesize
              buffers << [body_offset, len].pack("q<q<")
              if len > 0
                body_parts << raw_buf
                padded = align8(len)
                pad = padded - len
                body_parts << ("\x00".b * pad) if pad > 0
                body_offset += padded
              end
            end
          end

          body = body_parts.join

          fb = FlatBuffers::Builder.new
          nodes_vec = fb.create_vector_of_structs(nodes, struct_size: 16, struct_align: 8)
          buffers_vec = fb.create_vector_of_structs(buffers, struct_size: 16, struct_align: 8)

          fb.start_table(5)
          fb.add_int64(0, batch_len, force: true)
          fb.add_offset(1, nodes_vec)
          fb.add_offset(2, buffers_vec)
          rb_off = fb.end_table

          fb.start_table(5)
          fb.add_int16(0, METADATA_VERSION_V5, force: true)
          fb.add_uint8(1, MSG_HEADER_RECORD_BATCH, force: true)
          fb.add_offset(2, rb_off)
          fb.add_int64(3, body.bytesize, force: true)
          msg_off = fb.end_table

          [fb.finish(msg_off, align: 8), body]
        end

        def build_footer(schema, blocks, metadata: nil)
          fb = FlatBuffers::Builder.new
          schema_off = write_schema_table(fb, schema)
          dicts_vec = fb.create_vector_of_structs([], struct_size: 24, struct_align: 8)
          block_structs = blocks.map do |offset, meta_len, body_len|
            # struct Block { offset: int64, metaDataLength: int32, (4B pad), bodyLength: int64 }
            [offset, meta_len, 0, body_len].pack("q<l<l<q<")
          end
          batches_vec = fb.create_vector_of_structs(block_structs, struct_size: 24, struct_align: 8)
          meta_vec = write_key_values(fb, metadata)

          fb.start_table(5)
          fb.add_int16(0, METADATA_VERSION_V5, force: true)
          fb.add_offset(1, schema_off)
          fb.add_offset(2, dicts_vec)
          fb.add_offset(3, batches_vec)
          fb.add_offset(4, meta_vec) unless meta_vec.nil?
          footer_off = fb.end_table
          fb.finish(footer_off, align: 8)
        end

        def write_schema_table(fb, schema)
          field_offsets = schema.fields.map { |f| write_field_table(fb, f) }
          fields_vec = fb.create_vector_of_offsets(field_offsets)
          meta_vec = write_key_values(fb, schema.metadata)

          fb.start_table(4)
          fb.add_int16(0, ENDIANNESS_LITTLE, force: true)
          fb.add_offset(1, fields_vec)
          fb.add_offset(2, meta_vec) unless meta_vec.nil?
          fb.end_table
        end

        def write_field_table(fb, field)
          name_off = fb.create_string(field.name)
          type_enum, type_off = write_type_table(fb, field.type)
          children_vec = fb.create_vector_of_offsets([])
          meta_vec = write_key_values(fb, field.metadata)

          fb.start_table(7)
          fb.add_offset(0, name_off)
          fb.add_bool(1, field.nullable?, force: true)
          fb.add_uint8(2, type_enum, force: true)
          fb.add_offset(3, type_off)
          fb.add_offset(5, children_vec)
          fb.add_offset(6, meta_vec) unless meta_vec.nil?
          fb.end_table
        end

        def write_key_values(fb, hash)
          return nil if hash.nil? || hash.empty?

          kv_offsets = hash.map do |k, v|
            k_off = fb.create_string(k.to_s)
            v_off = fb.create_string(v.to_s)
            fb.start_table(2)
            fb.add_offset(0, k_off)
            fb.add_offset(1, v_off)
            fb.end_table
          end
          fb.create_vector_of_offsets(kv_offsets)
        end

        def write_type_table(fb, type)
          case type.kind
          when :null
            fb.start_table(0)
            [TYPE_NULL, fb.end_table]
          when :bool
            fb.start_table(0)
            [TYPE_BOOL, fb.end_table]
          when :int16
            fb.start_table(2)
            fb.add_int32(0, 16, force: true)
            fb.add_bool(1, true, force: true)
            [TYPE_INT, fb.end_table]
          when :int32
            fb.start_table(2)
            fb.add_int32(0, 32, force: true)
            fb.add_bool(1, true, force: true)
            [TYPE_INT, fb.end_table]
          when :int64
            fb.start_table(2)
            fb.add_int32(0, 64, force: true)
            fb.add_bool(1, true, force: true)
            [TYPE_INT, fb.end_table]
          when :uint32
            fb.start_table(2)
            fb.add_int32(0, 32, force: true)
            fb.add_bool(1, false, force: true)
            [TYPE_INT, fb.end_table]
          when :float32
            fb.start_table(1)
            fb.add_int16(0, PRECISION_SINGLE, force: true)
            [TYPE_FLOATING_POINT, fb.end_table]
          when :float64
            fb.start_table(1)
            fb.add_int16(0, PRECISION_DOUBLE, force: true)
            [TYPE_FLOATING_POINT, fb.end_table]
          when :utf8
            fb.start_table(0)
            [TYPE_UTF8, fb.end_table]
          when :binary
            fb.start_table(0)
            [TYPE_BINARY, fb.end_table]
          when :date32
            fb.start_table(1)
            # Date.unit defaults to MILLISECOND (1) in Schema.fbs, so DAY (0) MUST be written explicitly.
            fb.add_int16(0, DATE_UNIT_DAY, force: true)
            [TYPE_DATE, fb.end_table]
          when :time64_us
            fb.start_table(2)
            fb.add_int16(0, TIME_UNIT_MICROSECOND, force: true)
            fb.add_int32(1, 64, force: true)
            [TYPE_TIME, fb.end_table]
          when :timestamp_us
            tz_off = type.timezone ? fb.create_string(type.timezone) : nil
            fb.start_table(2)
            fb.add_int16(0, TIME_UNIT_MICROSECOND, force: true)
            fb.add_offset(1, tz_off) unless tz_off.nil?
            [TYPE_TIMESTAMP, fb.end_table]
          when :decimal128
            fb.start_table(3)
            fb.add_int32(0, type.precision, force: true)
            fb.add_int32(1, type.scale, force: true)
            fb.add_int32(2, 128, force: true)
            [TYPE_DECIMAL, fb.end_table]
          else
            raise EncodeError, "unsupported Arrow type: #{type.kind}"
          end
        end

        def encode_column(type, values, length)
          return [length, []] if type.kind == :null

          null_count, validity = build_validity_bitmap(values, length)

          case type.kind
          when :bool
            [null_count, [validity, encode_bool_values(values, length)]]
          when :int16
            [null_count, [validity, encode_fixed_values(values, length, "s<") { |v| parse_int(v) }]]
          when :int32
            [null_count, [validity, encode_fixed_values(values, length, "l<") { |v| parse_int(v) }]]
          when :int64
            [null_count, [validity, encode_fixed_values(values, length, "q<") { |v| parse_int(v) }]]
          when :uint32
            [null_count, [validity, encode_fixed_values(values, length, "V") { |v| parse_int(v) }]]
          when :float32
            [null_count, [validity, encode_fixed_values(values, length, "e") { |v| parse_float(v) }]]
          when :float64
            [null_count, [validity, encode_fixed_values(values, length, "E") { |v| parse_float(v) }]]
          when :date32
            [null_count, [validity, encode_fixed_values(values, length, "l<") { |v| parse_date32(v) }]]
          when :time64_us
            [null_count, [validity, encode_fixed_values(values, length, "q<") { |v| parse_time64_us(v) }]]
          when :timestamp_us
            [null_count, [validity, encode_fixed_values(values, length, "q<") { |v| parse_timestamp_us(v) }]]
          when :decimal128
            [null_count, [validity, encode_decimal128_values(values, length, type.scale)]]
          when :utf8
            offsets_buf, data_buf = encode_variable_bytes(values, length) { |v| coerce_utf8(v) }
            [null_count, [validity, offsets_buf, data_buf]]
          when :binary
            offsets_buf, data_buf = encode_variable_bytes(values, length) { |v| coerce_binary(v) }
            [null_count, [validity, offsets_buf, data_buf]]
          else
            raise EncodeError, "unsupported Arrow type: #{type.kind}"
          end
        end

        def build_validity_bitmap(values, length)
          null_count = 0
          i = 0
          while i < length
            null_count += 1 if values[i].nil?
            i += 1
          end
          return [0, "".b] if null_count == 0

          byte_len = (length + 7) >> 3
          bytes = Array.new(byte_len, 0)
          i = 0
          while i < length
            bytes[i >> 3] |= (1 << (i & 7)) unless values[i].nil?
            i += 1
          end
          [null_count, bytes.pack("C*")]
        end

        def encode_bool_values(values, length)
          byte_len = (length + 7) >> 3
          bytes = Array.new(byte_len, 0)
          i = 0
          while i < length
            v = values[i]
            bytes[i >> 3] |= (1 << (i & 7)) if !v.nil? && parse_bool(v)
            i += 1
          end
          bytes.pack("C*")
        end

        def encode_fixed_values(values, length, pack_fmt)
          nums = Array.new(length, 0)
          i = 0
          while i < length
            v = values[i]
            nums[i] = yield(v) unless v.nil?
            i += 1
          end
          nums.pack("#{pack_fmt}*")
        end

        def encode_decimal128_values(values, length, scale)
          out = +"".b
          i = 0
          while i < length
            v = values[i]
            n = v.nil? ? 0 : parse_decimal_unscaled(v, scale)
            low = n & 0xFFFF_FFFF_FFFF_FFFF
            high = (n >> 64) & 0xFFFF_FFFF_FFFF_FFFF
            out << [low, high].pack("Q<Q<")
            i += 1
          end
          out
        end

        def encode_variable_bytes(values, length)
          offsets = Array.new(length + 1, 0)
          data = +"".b
          running = 0
          i = 0
          while i < length
            v = values[i]
            unless v.nil?
              chunk = yield(v)
              running += chunk.bytesize
              if running > MAX_INT32_BYTES
                raise EncodeError, "variable-width column exceeds 2 GiB Int32 offset limit in a single RecordBatch"
              end
              data << chunk
            end
            offsets[i + 1] = running
            i += 1
          end
          [offsets.pack("l<*"), data]
        end

        def parse_bool(v)
          return v if v == true || v == false

          case v.to_s.strip.downcase
          when "t", "true", "1", "yes", "y", "on"
            true
          when "f", "false", "0", "no", "n", "off"
            false
          else
            raise EncodeError, "invalid boolean value: #{v.inspect}"
          end
        end

        def parse_int(v)
          return v if v.is_a?(Integer)

          Integer(v.to_s.strip, 10)
        rescue ArgumentError
          raise EncodeError, "invalid integer value: #{v.inspect}"
        end

        def parse_float(v)
          return v.to_f if v.is_a?(Numeric)

          s = v.to_s.strip.downcase
          return Float::NAN if s == "nan"
          return Float::INFINITY if s == "infinity" || s == "+infinity" || s == "inf" || s == "+inf"
          return -Float::INFINITY if s == "-infinity" || s == "-inf"

          Float(s)
        rescue ArgumentError
          raise EncodeError, "invalid float value: #{v.inspect}"
        end

        def parse_date32(v)
          return (v - EPOCH_DATE).to_i if v.is_a?(Date)

          (Date.iso8601(v.to_s.strip) - EPOCH_DATE).to_i
        rescue Date::Error
          raise EncodeError, "invalid date value: #{v.inspect}"
        end

        def parse_time64_us(v)
          m = TIME_RE.match(v.to_s.strip)
          raise EncodeError, "invalid time value: #{v.inspect}" unless m

          hh = m[1].to_i
          mm = m[2].to_i
          ss = m[3].to_i
          us = parse_fraction_us(m[4])
          ((hh * 3600) + (mm * 60) + ss) * 1_000_000 + us
        end

        def parse_timestamp_us(v)
          if v.is_a?(Time)
            return (v.tv_sec * 1_000_000) + v.tv_usec
          end

          m = TIMESTAMP_RE.match(v.to_s.strip)
          raise EncodeError, "invalid timestamp value: #{v.inspect}" unless m

          days = (Date.new(m[1].to_i, m[2].to_i, m[3].to_i) - EPOCH_DATE).to_i
          sec_of_day = (m[4].to_i * 3600) + (m[5].to_i * 60) + m[6].to_i
          us = parse_fraction_us(m[7])

          tz_offset_sec = if m[9]
            sign = m[9] == "-" ? -1 : 1
            tz_h = m[10].to_i
            tz_m = m[11] ? m[11].to_i : 0
            tz_s = m[12] ? m[12].to_i : 0
            sign * ((tz_h * 3600) + (tz_m * 60) + tz_s)
          else
            0
          end

          (((days * 86_400) + sec_of_day - tz_offset_sec) * 1_000_000) + us
        rescue Date::Error
          raise EncodeError, "invalid timestamp value: #{v.inspect}"
        end

        def parse_fraction_us(frac)
          return 0 if frac.nil? || frac.empty?

          frac.ljust(6, "0")[0, 6].to_i
        end

        def parse_decimal_unscaled(v, scale)
          s = v.to_s.strip
          m = DECIMAL_RE.match(s)
          raise EncodeError, "invalid decimal value: #{v.inspect}" unless m

          neg = m[1] == "-"
          int_part = m[2].to_i
          frac_str = (m[3] || "")
          if frac_str.length > scale
            frac_str = frac_str[0, scale]
          else
            frac_str = frac_str.ljust(scale, "0")
          end
          mag = (int_part * (10**scale)) + (scale > 0 ? frac_str.to_i : 0)
          neg ? -mag : mag
        end

        def coerce_utf8(v)
          case v
          when String
            v.encode(Encoding::UTF_8).b
          when Hash, Array
            JSON.generate(v).b
          else
            v.to_s.encode(Encoding::UTF_8).b
          end
        end

        def coerce_binary(v)
          if v.is_a?(String)
            return v.b if v.encoding == Encoding::ASCII_8BIT
            return [v.byteslice(2, v.bytesize - 2)].pack("H*") if v.start_with?("\\x")

            return unescape_pg_bytea(v)
          end
          v.to_s.b
        end

        def unescape_pg_bytea(str)
          out = +"".b
          i = 0
          len = str.bytesize
          while i < len
            ch = str.getbyte(i)
            if ch == 92 && i + 1 < len # backslash
              nxt = str.getbyte(i + 1)
              if nxt == 92
                out << "\\".b
                i += 2
              elsif i + 3 < len && str.byteslice(i + 1, 3).match?(/\A[0-7]{3}\z/)
                out << [str.byteslice(i + 1, 3).to_i(8)].pack("C")
                i += 4
              else
                out << ch
                i += 1
              end
            else
              out << ch
              i += 1
            end
          end
          out
        end
      end
    end
  end
end
