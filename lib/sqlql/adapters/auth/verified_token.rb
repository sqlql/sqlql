# frozen_string_literal: true

module SQLQL
  module Adapters
    module Auth
      # Verified token outcome carrying the resolved Principal along with
      # token metadata (expiration timestamp, verified claims, self-issued flag)
      # so TokenExchanger can enforce lifetime bounding and scope attenuation
      # without double-verifying signatures.
      class VerifiedToken
        attr_reader :principal, :expires_at, :claims

        def initialize(principal:, expires_at: nil, claims: nil, self_issued: false)
          @principal = principal
          @expires_at = expires_at
          @claims = claims
          @self_issued = !!self_issued
        end

        def self_issued?
          @self_issued
        end
      end
    end
  end
end
