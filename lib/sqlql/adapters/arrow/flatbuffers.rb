# frozen_string_literal: true

module SQLQL
  module Adapters
    module Arrow
      # Minimal, spec-compliant little-endian FlatBuffers builder and reader
      # covering the exact subset required by Apache Arrow IPC (Schema.fbs,
      # Message.fbs, and File.fbs).
      module FlatBuffers
        class Builder
          def initialize
            @chunks = []
            @pos = 0
            @min_align = 1
            @vtable = nil
            @object_start = nil
            @vtables = []
          end

          def offset
            @pos
          end

          # Ensure that after writing `additional_bytes`, the current position from
          # the end of the buffer is aligned to `size` bytes.
          def prep(size, additional_bytes)
            @min_align = size if size > @min_align
            pad = (size - ((@pos + additional_bytes) % size)) % size
            write_raw("\x00".b * pad) if pad > 0
          end

          def create_string(str)
            bytes = str.to_s.encode(Encoding::UTF_8).b
            prep(4, bytes.bytesize + 1)
            write_raw("\x00".b)
            write_raw(bytes) unless bytes.empty?
            write_uint32(bytes.bytesize)
            @pos
          end

          def create_vector_of_offsets(offsets)
            count = offsets.length
            prep(4, count * 4)
            offsets.reverse_each do |elem_off|
              prep(4, 0)
              write_uint32(@pos + 4 - elem_off)
            end
            write_uint32(count)
            @pos
          end

          def create_vector_of_structs(struct_chunks, struct_size:, struct_align:)
            count = struct_chunks.length
            total = count * struct_size
            prep(4, total)
            prep(struct_align, total)
            struct_chunks.reverse_each do |chunk|
              raise ArgumentError, "struct chunk size mismatch" unless chunk.bytesize == struct_size

              write_raw(chunk)
            end
            write_uint32(count)
            @pos
          end

          def start_table(num_fields)
            raise "nested table not allowed" unless @vtable.nil?

            @vtable = Array.new(num_fields, 0)
            @object_start = @pos
          end

          def add_bool(slot, value, force: false)
            return if !force && !value

            prep(1, 0)
            write_uint8(value ? 1 : 0)
            @vtable[slot] = @pos
          end

          def add_uint8(slot, value, default: 0, force: false)
            return if !force && value == default

            prep(1, 0)
            write_uint8(value)
            @vtable[slot] = @pos
          end

          def add_int16(slot, value, default: 0, force: false)
            return if !force && value == default

            prep(2, 0)
            write_int16(value)
            @vtable[slot] = @pos
          end

          def add_int32(slot, value, default: 0, force: false)
            return if !force && value == default

            prep(4, 0)
            write_int32(value)
            @vtable[slot] = @pos
          end

          def add_int64(slot, value, default: 0, force: false)
            return if !force && value == default

            prep(8, 0)
            write_int64(value)
            @vtable[slot] = @pos
          end

          def add_offset(slot, target_offset)
            return if target_offset.nil? || target_offset == 0

            prep(4, 0)
            write_uint32(@pos + 4 - target_offset)
            @vtable[slot] = @pos
          end

          def end_table
            # Reserve 4-byte placeholder for signed vtable soffset at table start.
            prep(4, 0)
            table_pos = @pos + 4
            object_size = table_pos - @object_start

            # Trim trailing zero slots from vtable.
            slots = @vtable.dup
            slots.pop while !slots.empty? && slots.last == 0

            vtable_entries = slots.map { |field_pos| field_pos == 0 ? 0 : (table_pos - field_pos) }
            vtable_size = 4 + (vtable_entries.length * 2)

            # Write vtable immediately before the table (at higher @pos, lower byte index)
            # so soffset = vtable_pos - table_pos is positive.
            # First write table's soffset placeholder, then align and write vtable,
            # OR compute vtable_pos directly since we know alignment!
            # Computing exact vtable padding after table_pos:
            # Table starts at table_pos (which is 4-byte aligned, hence 2-byte aligned).
            # VTable is written directly after table_pos (no padding needed since 4 % 2 == 0).
            vtable_pos = table_pos + vtable_size
            soffset = vtable_pos - table_pos
            write_int32(soffset)

            # Write vtable entries in reverse (back-to-front).
            vtable_entries.reverse_each { |off| write_uint16(off) }
            write_uint16(object_size)
            write_uint16(vtable_size)

            @vtable = nil
            @object_start = nil
            table_pos
          end

          def finish(root_table_pos, align: 8)
            final_align = align > @min_align ? align : @min_align
            prep(final_align, 4)
            write_uint32(@pos + 4 - root_table_pos)
            @chunks.reverse.join
          end

          private

          def write_uint8(v)
            write_raw([v].pack("C"))
          end

          def write_uint16(v)
            write_raw([v].pack("v"))
          end

          def write_int16(v)
            write_raw([v].pack("s<"))
          end

          def write_uint32(v)
            write_raw([v].pack("V"))
          end

          def write_int32(v)
            write_raw([v].pack("l<"))
          end

          def write_int64(v)
            write_raw([v].pack("q<"))
          end

          def write_raw(bytes)
            @chunks << bytes
            @pos += bytes.bytesize
          end
        end

        class Reader
          def initialize(bytes)
            @bytes = bytes.b
          end

          def root_table
            raise DecodeError, "truncated FlatBuffer" if @bytes.bytesize < 4

            read_uint32(0)
          end

          def field_pos(table_pos, slot)
            soff = read_int32(table_pos)
            vtable_pos = table_pos - soff
            vtable_size = read_uint16(vtable_pos)
            entry_offset = 4 + (slot * 2)
            return nil if entry_offset >= vtable_size

            rel = read_uint16(vtable_pos + entry_offset)
            rel == 0 ? nil : table_pos + rel
          end

          def read_bool(table_pos, slot, default: false)
            pos = field_pos(table_pos, slot)
            pos.nil? ? default : read_uint8(pos) != 0
          end

          def read_field_uint8(table_pos, slot, default: 0)
            pos = field_pos(table_pos, slot)
            pos.nil? ? default : read_uint8(pos)
          end

          def read_field_int16(table_pos, slot, default: 0)
            pos = field_pos(table_pos, slot)
            pos.nil? ? default : read_int16(pos)
          end

          def read_field_int32(table_pos, slot, default: 0)
            pos = field_pos(table_pos, slot)
            pos.nil? ? default : read_int32(pos)
          end

          def read_field_int64(table_pos, slot, default: 0)
            pos = field_pos(table_pos, slot)
            pos.nil? ? default : read_int64(pos)
          end

          def read_field_table(table_pos, slot)
            pos = field_pos(table_pos, slot)
            return nil if pos.nil?

            pos + read_uint32(pos)
          end

          def read_field_string(table_pos, slot)
            pos = field_pos(table_pos, slot)
            return nil if pos.nil?

            str_pos = pos + read_uint32(pos)
            len = read_uint32(str_pos)
            fetch(str_pos + 4, len).force_encoding(Encoding::UTF_8)
          end

          def read_vector_tables(table_pos, slot)
            pos = field_pos(table_pos, slot)
            return [] if pos.nil?

            vec_pos = pos + read_uint32(pos)
            count = read_uint32(vec_pos)
            require_range(vec_pos + 4, count * 4)
            out = Array.new(count)
            i = 0
            while i < count
              elem_ref = vec_pos + 4 + (i * 4)
              out[i] = elem_ref + read_uint32(elem_ref)
              i += 1
            end
            out
          end

          def read_vector_structs(table_pos, slot, struct_size:)
            pos = field_pos(table_pos, slot)
            return [] if pos.nil?

            vec_pos = pos + read_uint32(pos)
            count = read_uint32(vec_pos)
            base = vec_pos + 4
            require_range(base, count * struct_size)
            out = Array.new(count)
            i = 0
            while i < count
              out[i] = base + (i * struct_size)
              i += 1
            end
            out
          end

          def read_uint8(pos)
            fetch(pos, 1).getbyte(0)
          end

          def read_uint16(pos)
            fetch(pos, 2).unpack1("v")
          end

          def read_int16(pos)
            fetch(pos, 2).unpack1("s<")
          end

          def read_uint32(pos)
            fetch(pos, 4).unpack1("V")
          end

          def read_int32(pos)
            fetch(pos, 4).unpack1("l<")
          end

          def read_int64(pos)
            fetch(pos, 8).unpack1("q<")
          end

          private

          def fetch(pos, size)
            require_range(pos, size)
            @bytes.byteslice(pos, size)
          end

          def require_range(pos, size)
            return if pos >= 0 && pos + size <= @bytes.bytesize

            raise DecodeError, "FlatBuffer reference outside of buffer"
          end
        end
      end
    end
  end
end
