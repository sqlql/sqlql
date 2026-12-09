# frozen_string_literal: true

require "json"

module SQLQL
  module Adapters
    module Rack
      # Server-Sent Events (SSE) streaming helper for `EMIT CHANGES` Live Queries.
      module SSE
        CONTENT_TYPE_SSE = "text/event-stream; charset=utf-8"

        def self.format_event(event:, data:, id: nil)
          payload = data.is_a?(String) ? data : JSON.generate(data)
          out = +""
          out << "id: #{id}\n" unless id.nil?
          out << "event: #{event}\n"
          payload.each_line do |line|
            out << "data: #{line.chomp}\n"
          end
          out << "\n"
          out
        end

        class StreamBody
          def initialize(live_query_manager:, subscription:, queue:, max_events: nil)
            @live_query_manager = live_query_manager
            @subscription = subscription
            @queue = queue
            @max_events = max_events
            @closed = false
          end

          def each
            sent = 0
            while !@closed
              break if !@max_events.nil? && sent >= @max_events

              update = @queue.pop
              break if update.nil?

              yield SSE.format_event(
                event: update.event_type,
                data: { "rows" => update.rows, "subscription_id" => update.subscription_id }
              )
              sent += 1
            end
          ensure
            close
          end

          def close
            return if @closed

            @closed = true
            @live_query_manager.unsubscribe(@subscription.id)
            @queue.close if @queue.respond_to?(:close)
          end
        end

        def self.stream_response(live_query_manager:, request:, request_id:, max_events: nil)
          queue = Thread::Queue.new
          result = live_query_manager.subscribe(request) do |update|
            queue << update unless queue.closed?
          end

          unless result.ok?
            return [
              result.status,
              {
                "content-type" => "application/json; charset=utf-8",
                "x-request-id" => request_id
              },
              [JSON.generate({ "error" => result.error })]
            ]
          end

          body = StreamBody.new(
            live_query_manager: live_query_manager,
            subscription: result.subscription,
            queue: queue,
            max_events: max_events
          )

          [
            200,
            {
              "content-type" => CONTENT_TYPE_SSE,
              "cache-control" => "no-cache",
              "x-request-id" => request_id
            },
            body
          ]
        end
      end
    end
  end
end
