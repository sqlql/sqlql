# frozen_string_literal: true

require_relative "error"
require_relative "nonce_key"

module SQLQL
  module Adapters
    module HTTPSignature
      # `replay_guard` for a single-process server: accepts each
      # `keyid` + `nonce` pair once while its signature is still fresh.
      #
      # The memory is local to the process. With several workers or hosts a
      # replay can reach a process that has not seen the nonce, so use
      # Pg::ReplayGuard there.
      #
      # When `max_entries` unexpired nonces are held, new signatures are
      # refused; forgetting one early would make it replayable.
      class MemoryReplayGuard
        def initialize(max_entries: 100_000, clock: nil)
          unless max_entries.is_a?(Integer) && max_entries > 0
            raise ArgumentError, "max_entries must be a positive Integer"
          end

          @max_entries = max_entries
          @clock = clock || -> { Time.now.to_i }
          @seen = {}
          @swept_at = nil
          @mutex = Mutex.new
        end

        def call(verification)
          key = NonceKey.digest(verification)
          @mutex.synchronize do
            sweep(@clock.call)
            next false if @seen.key?(key)
            raise Error, :replay_guard_full if @seen.length >= @max_entries

            @seen[key] = verification.valid_until
            true
          end
        end

        private

        # At most one pass per clock second keeps the cost bounded.
        def sweep(now)
          return if @swept_at == now

          @seen.delete_if { |_key, valid_until| valid_until < now }
          @swept_at = now
        end
      end
    end
  end
end
