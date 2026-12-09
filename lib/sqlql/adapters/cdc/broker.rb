# frozen_string_literal: true

module SQLQL
  module Adapters
    module CDC
      # In-process Pub/Sub fanout broker decoupling CDC ingest (PgNotify / PgLogical)
      # from live query subscribers. Matches the interface for external brokers
      # (Redis/Valkey, NATS, Google Cloud Pub/Sub, Cloudflare Durable Objects).
      class InMemoryBroker
        def initialize
          @subscribers = {}
          @counter = 0
          @mutex = Mutex.new
        end

        def subscribe(&block)
          raise ArgumentError, "block is required" if block.nil?

          @mutex.synchronize do
            @counter += 1
            id = "broker-sub-#{@counter}"
            @subscribers[id] = block
            id
          end
        end

        def unsubscribe(id)
          @mutex.synchronize do
            !@subscribers.delete(id).nil?
          end
        end

        def publish(change_event)
          callbacks = @mutex.synchronize { @subscribers.values.dup }
          callbacks.each do |cb|
            cb.call(change_event)
          end
          callbacks.length
        end
      end
    end
  end
end
