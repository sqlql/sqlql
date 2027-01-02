# frozen_string_literal: true

module SQLQL
  module Adapters
    module HTTPSignature
      # `reason` is a machine-readable symbol for logs and tests. It is never
      # meant to be echoed to an unauthenticated client.
      class Error < StandardError
        attr_reader :reason

        def initialize(reason, message = nil)
          @reason = reason
          super(message || reason.to_s)
        end
      end
    end
  end
end
