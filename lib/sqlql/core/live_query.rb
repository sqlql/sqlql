# frozen_string_literal: true

require_relative "engine"

module SQLQL
  module Core
    class LiveQuerySpec
      attr_reader :sql

      def initialize(sql:, live:)
        @sql = sql
        @live = live
      end

      def live?
        @live
      end
    end

    # Parses trailing `EMIT CHANGES` clause from SQLQL queries without Regexp.
    module LiveQueryParser
      def self.parse(raw_sql)
        return LiveQuerySpec.new(sql: "", live: false) if raw_sql.nil?

        trimmed = raw_sql.strip
        has_semicolon = trimmed.end_with?(";")
        body = has_semicolon ? trimmed[0, trimmed.length - 1].rstrip : trimmed

        words = split_trailing_two_words(body)
        if !words.nil? && words[0].upcase == "EMIT" && words[1].upcase == "CHANGES"
          base_sql = words[2].rstrip
          LiveQuerySpec.new(sql: base_sql, live: true)
        else
          LiveQuerySpec.new(sql: raw_sql, live: false)
        end
      end

      # Returns [second_last_word, last_word, prefix_before_second_last] or nil.
      def self.split_trailing_two_words(str)
        idx = str.length - 1
        while idx >= 0 && whitespace?(str[idx])
          idx -= 1
        end
        return nil if idx < 0

        end2 = idx
        while idx >= 0 && !whitespace?(str[idx])
          idx -= 1
        end
        word2 = str[idx + 1, end2 - idx]

        while idx >= 0 && whitespace?(str[idx])
          idx -= 1
        end
        return nil if idx < 0

        end1 = idx
        while idx >= 0 && !whitespace?(str[idx])
          idx -= 1
        end
        word1 = str[idx + 1, end1 - idx]
        prefix = idx >= 0 ? str[0, idx + 1] : ""

        [word1, word2, prefix]
      end

      def self.whitespace?(ch)
        ch == " " || ch == "\t" || ch == "\n" || ch == "\r"
      end
    end

    class ChangeEvent
      attr_reader :table, :operation, :schema, :record_id, :payload, :lsn

      def self.resync(lsn: nil)
        new(table: "*", operation: :resync, schema: "*", lsn: lsn)
      end

      def initialize(table:, operation:, schema: "public", record_id: nil, payload: nil, lsn: nil)
        @table = table.to_s.downcase
        @operation = operation.to_sym
        @schema = schema.to_s.downcase
        @record_id = record_id
        @payload = payload
        @lsn = lsn
      end

      def resync?
        @operation == :resync || @table == "*"
      end
    end

    class LiveUpdate
      attr_reader :subscription_id, :event_type, :rows, :error, :change_event

      def initialize(subscription_id:, event_type:, rows: nil, error: nil, change_event: nil)
        @subscription_id = subscription_id
        @event_type = event_type
        @rows = rows
        @error = error
        @change_event = change_event
      end
    end

    class LiveSubscription
      attr_reader :id, :request, :referenced_tables, :last_rows, :callback

      def initialize(id:, request:, referenced_tables:, last_rows:, callback:)
        @id = id
        @request = request
        @referenced_tables = referenced_tables.map { |t| t.to_s.downcase }
        @last_rows = last_rows
        @callback = callback
      end

      def matches_table?(table_name)
        @referenced_tables.include?(table_name.to_s.downcase)
      end

      def update_rows(new_rows)
        return false if @last_rows == new_rows

        @last_rows = new_rows
        true
      end
    end

    class SubscribeResult
      attr_reader :status, :subscription, :initial_update, :error

      def initialize(ok:, status:, subscription: nil, initial_update: nil, error: nil)
        @ok = ok
        @status = status
        @subscription = subscription
        @initial_update = initial_update
        @error = error
      end

      def ok?
        @ok
      end
    end

    # Manages active `EMIT CHANGES` subscriptions and re-evaluates only affected
    # subscriptions through Core::Engine so every pushed update preserves row
    # policies, column label auth, and tenant isolation.
    class LiveQueryManager
      def initialize(engine:, id_generator: nil, shared_queries: [])
        @shared_queries = shared_queries.map { |sql| LiveQueryParser.parse(sql).sql }
        @engine = engine
        @id_generator = id_generator
        @counter = 0
        @subscriptions = {}
      end

      def subscription_count
        @subscriptions.length
      end

      def subscribe(request, on_update: nil, &block)
        callback = on_update || block
        parsed = LiveQueryParser.parse(request.sql)
        base_request = QueryRequest.new(
          sql: parsed.sql,
          context: request.context,
          role: request.role,
          actor: request.actor,
          acting_for: request.acting_for,
          why: request.why,
          request_id: request.request_id,
          min_lsn: request.min_lsn
        )

        initial_response = @engine.execute_query(base_request)
        unless initial_response.ok?
          return SubscribeResult.new(
            ok: false,
            status: initial_response.status,
            error: initial_response.error
          )
        end

        sub_id = next_subscription_id
        tables = initial_response.audit_event.nil? ? [] : initial_response.audit_event.tables
        sub = LiveSubscription.new(
          id: sub_id,
          request: base_request,
          referenced_tables: tables,
          last_rows: initial_response.rows,
          callback: callback
        )
        @subscriptions[sub_id] = sub

        initial_update = LiveUpdate.new(
          subscription_id: sub_id,
          event_type: :snapshot,
          rows: initial_response.rows
        )
        callback.call(initial_update) unless callback.nil?

        SubscribeResult.new(
          ok: true,
          status: 200,
          subscription: sub,
          initial_update: initial_update
        )
      end

      def unsubscribe(subscription_id)
        !@subscriptions.delete(subscription_id).nil?
      end

      def handle_change(change_event)
        emitted = []
        live_results = {}
        is_resync = change_event.resync?
        @subscriptions.each_value do |sub|
          next unless is_resync || sub.matches_table?(change_event.table)

          shared = @shared_queries.include?(sub.request.sql)
          response = if shared
            @engine.execute_query(sub.request, live_results: live_results)
          else
            @engine.execute_query(sub.request)
          end
          next unless response.ok?
          rows = shared ? copy_result(response.rows) : response.rows
          next unless sub.update_rows(rows)

          update = LiveUpdate.new(
            subscription_id: sub.id,
            event_type: :update,
            rows: shared ? copy_result(rows) : rows,
            change_event: change_event
          )
          sub.callback.call(update) unless sub.callback.nil?
          emitted << update
        end
        emitted
      end

      private

      # Neither callback mutations nor a subscriber's history may affect its peers.
      def copy_result(value)
        if value.is_a?(Array)
          value.map { |item| copy_result(item) }
        elsif value.is_a?(Hash)
          copy = {}
          value.each { |k, v| copy[k] = copy_result(v) }
          copy
        elsif value.is_a?(String)
          value.dup
        else
          value
        end
      end

      def next_subscription_id
        if @id_generator
          @id_generator.call
        else
          @counter += 1
          "sub-#{@counter}"
        end
      end
    end
  end
end
