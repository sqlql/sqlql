# frozen_string_literal: true

require "digest"
require "json"
require_relative "error"

module SQLQL
  module Adapters
    module HTTPSignature
      # Fixed-size identity of a signature's `keyid` + `nonce` pair, shared by
      # the replay guards. A signature without a nonce cannot be told apart
      # from its replay and is refused.
      module NonceKey
        def self.digest(verification)
          nonce = verification.nonce
          raise Error, :missing_nonce unless nonce.is_a?(String) && !nonce.empty?

          Digest::SHA256.hexdigest(JSON.generate([verification.keyid, nonce]))
        end
      end
    end
  end
end
