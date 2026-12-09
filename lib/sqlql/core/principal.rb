# frozen_string_literal: true

module SQLQL
  module Core
    # Authenticated identity passed from transport/auth adapters into Core.
    # Core never parses JWTs, cookies, or OAuth tokens directly.
    class Principal
      attr_reader :actor, :role, :context, :acting_for, :auth_method

      def self.anonymous(role: "anonymous", context: {})
        new(
          actor: "anonymous",
          role: role,
          context: context,
          acting_for: nil,
          auth_method: :anonymous
        )
      end

      def initialize(actor:, role: nil, context: {}, acting_for: nil, auth_method: :unknown)
        @actor = actor.to_s
        @role = role.nil? ? nil : role.to_s
        @context = context || {}
        @acting_for = acting_for.nil? ? nil : acting_for.to_s
        @auth_method = auth_method
      end

      def anonymous?
        @auth_method == :anonymous || @actor == "anonymous"
      end
    end

    # Cryptographically verified OIDC / WIF JWT claims handed from an auth adapter
    # to Core::TrustPolicy for deterministic Principal resolution.
    class VerifiedClaims
      attr_reader :issuer, :subject, :audience, :claims, :expires_at

      def initialize(issuer:, subject:, audience:, claims: {}, expires_at: nil)
        @issuer = issuer.to_s
        @subject = subject.to_s
        @audience = audience
        @claims = claims || {}
        @expires_at = expires_at
      end

      def audience_includes?(expected)
        if @audience.is_a?(Array)
          @audience.include?(expected)
        else
          @audience == expected
        end
      end

      def claim(key)
        @claims[key.to_s]
      end
    end

    # Deterministic claim-to-Principal mapping rule for human OIDC and Inbound WIF
    # (GitHub Actions, Google Cloud Workload Identity, AWS IAM/EKS, Kubernetes ServiceAccount).
    class TrustRule
      attr_reader :issuer, :audience, :match, :role, :actor_claim, :actor_prefix,
                  :context_claims, :acting_for_claim, :auth_method

      def initialize(
        issuer:,
        audience:,
        role:,
        match: {},
        actor_claim: "sub",
        actor_prefix: nil,
        context_claims: {},
        acting_for_claim: nil,
        auth_method: :wif
      )
        @issuer = issuer.to_s
        @audience = audience.to_s
        @role = role.to_s
        @match = match || {}
        @actor_claim = actor_claim.to_s
        @actor_prefix = actor_prefix
        @context_claims = context_claims || {}
        @acting_for_claim = acting_for_claim.nil? ? nil : acting_for_claim.to_s
        @auth_method = auth_method
      end

      def matches?(verified_claims)
        return false unless verified_claims.issuer == @issuer
        return false unless verified_claims.audience_includes?(@audience)

        @match.each do |claim_key, expected|
          actual = verified_claims.claim(claim_key)
          if expected.is_a?(Array)
            return false unless expected.include?(actual)
          else
            return false unless actual == expected
          end
        end

        true
      end

      def build_principal(verified_claims)
        raw_actor = verified_claims.claim(@actor_claim)
        raw_actor = verified_claims.subject if raw_actor.nil?
        actor_str = @actor_prefix.nil? ? raw_actor.to_s : "#{@actor_prefix}#{raw_actor}"

        ctx = {}
        @context_claims.each do |ctx_key, claim_key|
          val = verified_claims.claim(claim_key)
          ctx[ctx_key] = val unless val.nil?
        end

        acting_for = @acting_for_claim.nil? ? nil : verified_claims.claim(@acting_for_claim)

        Principal.new(
          actor: actor_str,
          role: @role,
          context: ctx,
          acting_for: acting_for,
          auth_method: @auth_method
        )
      end
    end

    class TrustPolicy
      attr_reader :rules

      def initialize(rules: [])
        @rules = rules
      end

      def resolve(verified_claims)
        @rules.each do |rule|
          return rule.build_principal(verified_claims) if rule.matches?(verified_claims)
        end
        nil
      end
    end
  end
end
