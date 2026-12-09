# frozen_string_literal: true

require "json"
require_relative "../../core/command_dsl"
require_relative "../../core/live_query"

module SQLQL
  module Adapters
    module CDC
      # Zero-config PostgreSQL LISTEN/NOTIFY + trigger CDC adapter.
      # Requires no DB restart or wal_level=logical; ideal for local dev and small deployments.
      class PgNotify
        def self.trigger_sql(table:, schema: "public", channel: "sqlql_changes", id_column: "id")
          Core::CommandDSL.validate_identifier!(table, "table")
          Core::CommandDSL.validate_identifier!(schema, "schema")
          Core::CommandDSL.validate_identifier!(channel, "channel")
          Core::CommandDSL.validate_identifier!(id_column, "id_column")

          fn_name = "sqlql_notify_#{table}"
          trg_name = "sqlql_trg_#{table}_changes"

          <<~SQL
            CREATE OR REPLACE FUNCTION "#{schema}"."#{fn_name}"()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $sqlql$
            DECLARE
              v_id text;
            BEGIN
              IF TG_OP = 'DELETE' THEN
                v_id := OLD."#{id_column}"::text;
              ELSE
                v_id := NEW."#{id_column}"::text;
              END IF;
              PERFORM pg_notify(
                '#{channel}',
                json_build_object(
                  'schema', TG_TABLE_SCHEMA,
                  'table', TG_TABLE_NAME,
                  'op', TG_OP,
                  'id', v_id
                )::text
              );
              RETURN NULL;
            END;
            $sqlql$;

            DROP TRIGGER IF EXISTS "#{trg_name}" ON "#{schema}"."#{table}";
            CREATE TRIGGER "#{trg_name}"
              AFTER INSERT OR UPDATE OR DELETE ON "#{schema}"."#{table}"
              FOR EACH ROW EXECUTE FUNCTION "#{schema}"."#{fn_name}"();
          SQL
        end

        def initialize(connection:, channel: "sqlql_changes", broker: nil)
          Core::CommandDSL.validate_identifier!(channel, "channel")
          @connection = connection
          @channel = channel.to_s
          @broker = broker
          @listening = false
          @running = false
        end

        def ensure_listening!
          return if @listening

          @connection.exec(%(LISTEN "#{@channel}"))
          @listening = true
        end

        # Re-establish LISTEN after a PostgreSQL restart/upgrade/failover and
        # broadcast a ResyncEvent so live subscribers recover any missed updates.
        def reconnect_and_resync!(new_connection: nil)
          @connection = new_connection unless new_connection.nil?
          @listening = false
          ensure_listening!
          event = Core::ChangeEvent.resync
          @broker.publish(event) unless @broker.nil?
          event
        end

        def parse_payload(json_str)
          data = JSON.parse(json_str)
          return nil unless data.is_a?(Hash) && data["table"].is_a?(String)

          op = normalize_op(data["op"])
          Core::ChangeEvent.new(
            schema: data["schema"] || "public",
            table: data["table"],
            operation: op,
            record_id: data["id"],
            payload: data
          )
        rescue JSON::ParserError
          nil
        end

        def listen_once(timeout: 1.0, &on_event)
          ensure_listening!
          event = nil
          @connection.wait_for_notify(timeout) do |_channel, _pid, payload|
            event = parse_payload(payload)
            next if event.nil?

            @broker.publish(event) unless @broker.nil?
            on_event.call(event) unless on_event.nil?
          end
          event
        end

        def start(timeout: 1.0, &on_event)
          @running = true
          while @running
            listen_once(timeout: timeout, &on_event)
          end
        end

        def stop
          @running = false
        end

        private

        def normalize_op(raw_op)
          case raw_op.to_s.upcase
          when "INSERT" then :insert
          when "UPDATE" then :update
          when "DELETE" then :delete
          when "TRUNCATE" then :truncate
          else :update
          end
        end
      end
    end
  end
end
