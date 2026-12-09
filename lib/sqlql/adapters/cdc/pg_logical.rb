# frozen_string_literal: true

require_relative "../../core/command_dsl"
require_relative "../../core/live_query"

module SQLQL
  module Adapters
    module CDC
      # PostgreSQL Logical Replication (`pgoutput`) CDC adapter.
      # Provides publication/slot DDL, WAL lag monitoring SQL (`max_slot_wal_keep_size`),
      # and a pure-Ruby binary `pgoutput` protocol decoder.
      class PgLogical
        def self.publication_sql(publication:, tables:, schema: "public")
          Core::CommandDSL.validate_identifier!(publication, "publication")
          Core::CommandDSL.validate_identifier!(schema, "schema")
          raise ArgumentError, "tables must not be empty" if tables.empty?

          table_list = tables.map do |t|
            Core::CommandDSL.validate_identifier!(t, "table")
            %("#{schema}"."#{t}")
          end.join(", ")

          %(CREATE PUBLICATION "#{publication}" FOR TABLE #{table_list};)
        end

        def self.create_slot_sql(slot_name:, failover: false)
          Core::CommandDSL.validate_identifier!(slot_name, "slot_name")
          if failover
            "SELECT pg_create_logical_replication_slot('#{slot_name}', 'pgoutput', false, false, true);"
          else
            "SELECT pg_create_logical_replication_slot('#{slot_name}', 'pgoutput');"
          end
        end

        def self.slot_exists_sql(slot_name:)
          Core::CommandDSL.validate_identifier!(slot_name, "slot_name")
          "SELECT slot_name, confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = '#{slot_name}';"
        end

        def self.slot_lag_sql(slot_name:)
          Core::CommandDSL.validate_identifier!(slot_name, "slot_name")
          <<~SQL.strip
            SELECT slot_name, active, restart_lsn, confirmed_flush_lsn,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn) AS retained_wal_bytes
            FROM pg_replication_slots
            WHERE slot_name = '#{slot_name}';
          SQL
        end

        # Pure-Ruby binary decoder for PostgreSQL Logical Streaming Replication
        # Protocol v1 (`pgoutput`): handles Relation (R), Begin (B), Insert (I),
        # Update (U), Delete (D), Truncate (T), and Commit (C).
        class PgOutputDecoder
          def initialize
            @relations = {}
            @current_lsn = nil
          end

          def decode(binary_msg)
            return nil if binary_msg.nil? || binary_msg.empty?

            data = binary_msg.b
            msg_type = data.byteslice(0, 1)

            case msg_type
            when "B"
              lsn_int = data.byteslice(1, 8).unpack1("Q>")
              @current_lsn = format_lsn(lsn_int)
              nil
            when "C"
              @current_lsn = nil
              nil
            when "R"
              decode_relation(data)
              nil
            when "I"
              decode_insert(data)
            when "U"
              decode_update(data)
            when "D"
              decode_delete(data)
            when "T"
              decode_truncate(data)
            else
              nil
            end
          end

          private

          def decode_relation(data)
            offset = 1
            rel_id = data.byteslice(offset, 4).unpack1("N")
            offset += 4

            namespace, offset = read_cstring(data, offset)
            rel_name, offset = read_cstring(data, offset)
            offset += 1 # replica identity setting

            ncols = data.byteslice(offset, 2).unpack1("n")
            offset += 2

            columns = []
            ncols.times do
              flags = data.getbyte(offset)
              offset += 1
              col_name, offset = read_cstring(data, offset)
              offset += 8 # type_oid (4) + type_modifier (4)
              columns << { name: col_name, key: (flags & 1) == 1 }
            end

            @relations[rel_id] = {
              schema: namespace.empty? ? "public" : namespace,
              table: rel_name,
              columns: columns
            }
          end

          def decode_insert(data)
            rel_id = data.byteslice(1, 4).unpack1("N")
            rel = @relations[rel_id]
            return nil if rel.nil?

            # byte 5 is 'N'
            tuple, = decode_tuple(data, 6, rel[:columns])
            build_event(rel, :insert, tuple)
          end

          def decode_update(data)
            rel_id = data.byteslice(1, 4).unpack1("N")
            rel = @relations[rel_id]
            return nil if rel.nil?

            offset = 5
            tag = data.byteslice(offset, 1)
            if tag == "K" || tag == "O"
              _, offset = decode_tuple(data, offset + 1, rel[:columns])
              tag = data.byteslice(offset, 1)
            end
            return nil unless tag == "N"

            tuple, = decode_tuple(data, offset + 1, rel[:columns])
            build_event(rel, :update, tuple)
          end

          def decode_delete(data)
            rel_id = data.byteslice(1, 4).unpack1("N")
            rel = @relations[rel_id]
            return nil if rel.nil?

            # byte 5 is 'K' or 'O'
            tuple, = decode_tuple(data, 6, rel[:columns])
            build_event(rel, :delete, tuple)
          end

          def decode_truncate(data)
            nrels = data.byteslice(1, 4).unpack1("N")
            return nil if nrels == 0

            # skip 1 byte options at offset 5
            rel_id = data.byteslice(6, 4).unpack1("N")
            rel = @relations[rel_id]
            return nil if rel.nil?

            Core::ChangeEvent.new(
              schema: rel[:schema],
              table: rel[:table],
              operation: :truncate,
              lsn: @current_lsn
            )
          end

          def decode_tuple(data, offset, columns)
            ncols = data.byteslice(offset, 2).unpack1("n")
            offset += 2
            values = {}

            ncols.times do |idx|
              col_name = columns[idx] ? columns[idx][:name] : "col_#{idx}"
              kind = data.byteslice(offset, 1)
              offset += 1

              case kind
              when "n"
                values[col_name] = nil
              when "u"
                values[col_name] = :unchanged_toast
              when "t", "b"
                len = data.byteslice(offset, 4).unpack1("N")
                offset += 4
                val = data.byteslice(offset, len)
                offset += len
                values[col_name] = kind == "t" ? val.force_encoding(Encoding::UTF_8) : val
              end
            end

            [values, offset]
          end

          def build_event(rel, op, tuple)
            key_col = rel[:columns].find { |c| c[:key] } || rel[:columns].first
            record_id = key_col ? tuple[key_col[:name]] : nil

            Core::ChangeEvent.new(
              schema: rel[:schema],
              table: rel[:table],
              operation: op,
              record_id: record_id,
              payload: tuple,
              lsn: @current_lsn
            )
          end

          def read_cstring(data, offset)
            null_pos = data.index("\x00".b, offset)
            raise ArgumentError, "unterminated cstring in pgoutput message" if null_pos.nil?

            str = data.byteslice(offset, null_pos - offset).force_encoding(Encoding::UTF_8)
            [str, null_pos + 1]
          end

          def format_lsn(lsn_int)
            high = (lsn_int >> 32) & 0xffffffff
            low = lsn_int & 0xffffffff
            format("%X/%X", high, low)
          end
        end

        def initialize(broker: nil, decoder: nil)
          @broker = broker
          @decoder = decoder || PgOutputDecoder.new
        end

        # Ensures the logical replication slot exists (auto-recreating it after
        # major PostgreSQL upgrades or Blue/Green cutovers) and publishes a
        # ResyncEvent to the broker so all LiveQuery subscribers re-evaluate cleanly.
        def ensure_slot!(connection:, slot_name:, failover: false, emit_resync_on_create: true)
          res = connection.exec(self.class.slot_exists_sql(slot_name: slot_name))
          rows = res.respond_to?(:to_a) ? res.to_a : []
          return { created: false, resynced: false } unless rows.empty?

          connection.exec(self.class.create_slot_sql(slot_name: slot_name, failover: failover))
          resynced = false
          if emit_resync_on_create && !@broker.nil?
            @broker.publish(Core::ChangeEvent.resync)
            resynced = true
          end
          { created: true, resynced: resynced }
        end

        def publish_resync!(lsn: nil)
          event = Core::ChangeEvent.resync(lsn: lsn)
          @broker.publish(event) unless @broker.nil?
          event
        end

        def handle_wal_message(binary_msg, &on_event)
          event = @decoder.decode(binary_msg)
          return nil if event.nil?

          @broker.publish(event) unless @broker.nil?
          on_event.call(event) unless on_event.nil?
          event
        end
      end
    end
  end
end
