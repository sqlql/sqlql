# frozen_string_literal: true

require "digest"
require "json"
require "openssl"
require_relative "../../core/principal"
require_relative "jwks"
require_relative "verified_token"

module SQLQL
  module Adapters
    module Auth
      # Verifies OIDC / Workload Identity Federation (WIF) JWTs against a single
      # JWKS store or a map of trusted issuers (supporting RS256, ES256, and EdDSA
      # via Ruby stdlib OpenSSL) and resolves verified claims through
      # Core::TrustPolicy into a Principal.
      class OIDCVerifier
        ALLOWED_ALGORITHMS = JWK::SUPPORTED_ALGORITHMS
        DEFAULT_ALLOWED_TYPES = %w[jwt at+jwt application/at+jwt].freeze

        def initialize(
          trust_policy: nil,
          jwks_uri: nil,
          jwks_provider: nil,
          jwks: nil,
          jwks_store: nil,
          issuers: nil,
          jwks_ttl_seconds: 300,
          min_refresh_interval_seconds: 30,
          leeway_seconds: 30,
          max_token_age_seconds: nil,
          allowed_types: DEFAULT_ALLOWED_TYPES,
          allow_insecure_http: false,
          http_getter: nil,
          revoked_jti: nil,
          clock: nil
        )
          @trust_policy = trust_policy
          @leeway_seconds = leeway_seconds
          @max_token_age_seconds = max_token_age_seconds
          @allowed_types = allowed_types.nil? ? nil : allowed_types.map { |t| t.to_s.downcase }
          @revoked_jti = revoked_jti
          @clock = clock || -> { Time.now.to_i }

          @issuer_stores = build_issuer_stores(
            issuers,
            ttl_seconds: jwks_ttl_seconds,
            min_refresh_interval_seconds: min_refresh_interval_seconds,
            allow_insecure_http: allow_insecure_http,
            http_getter: http_getter
          )
          @jwks_store = jwks_store || build_default_store(
            jwks: jwks,
            jwks_provider: jwks_provider,
            jwks_uri: jwks_uri,
            ttl_seconds: jwks_ttl_seconds,
            min_refresh_interval_seconds: min_refresh_interval_seconds,
            allow_insecure_http: allow_insecure_http,
            http_getter: http_getter
          )
        end

        def call(token)
          verify(token)
        end

        def verify(token)
          verify_with_metadata(token)&.principal
        end

        def verify_with_metadata(token, _env = nil)
          return nil if @trust_policy.nil?

          claims = verify_claims(token)
          return nil if claims.nil?

          principal = @trust_policy.resolve(claims)
          return nil if principal.nil?

          VerifiedToken.new(
            principal: principal,
            expires_at: claims.expires_at,
            claims: claims.claims,
            self_issued: false
          )
        end

        def verify_claims(token)
          return nil unless token.is_a?(String)

          parts = token.split(".", -1)
          return nil unless parts.length == 3

          header = decode_json_segment(parts[0])
          payload = decode_json_segment(parts[1])
          signature = Base64URL.decode(parts[2])
          return nil if header.nil? || payload.nil? || signature.nil?

          alg = header["alg"]
          return nil unless ALLOWED_ALGORITHMS.include?(alg)
          return nil unless valid_type?(header["typ"])

          now = @clock.call
          return nil unless valid_timestamps?(payload, now)
          return nil if jti_revoked?(payload["jti"])

          store = resolve_store(payload["iss"])
          return nil if store.nil?

          signing_input = "#{parts[0]}.#{parts[1]}"
          keys = store.find_keys(kid: header["kid"], alg: alg)
          return nil if keys.empty?
          return nil unless keys.any? { |key| key.verify(signing_input, signature) }

          Core::VerifiedClaims.new(
            issuer: payload["iss"].to_s,
            subject: payload["sub"].to_s,
            audience: payload["aud"],
            claims: payload,
            expires_at: payload["exp"]
          )
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError
          nil
        end

        def clear_cache!
          @jwks_store&.clear_cache!
          @issuer_stores&.each_value(&:clear_cache!)
        end

        private

        def build_issuer_stores(issuers, ttl_seconds:, min_refresh_interval_seconds:, allow_insecure_http:, http_getter:)
          return nil if issuers.nil? || issuers.empty?

          stores = {}
          issuers.each do |issuer_url, cfg|
            iss = issuer_url.to_s
            stores[iss] = if cfg.is_a?(JWKSStore)
              cfg
            elsif cfg.is_a?(Hash)
              JWKSStore.new(
                jwks: cfg[:jwks],
                jwks_provider: cfg[:jwks_provider],
                jwks_uri: cfg[:jwks_uri],
                issuer: iss,
                discover: cfg.fetch(:discover, cfg[:jwks].nil? && cfg[:jwks_provider].nil? && cfg[:jwks_uri].nil?),
                ttl_seconds: cfg.fetch(:ttl_seconds, ttl_seconds),
                min_refresh_interval_seconds: cfg.fetch(:min_refresh_interval_seconds, min_refresh_interval_seconds),
                allow_insecure_http: cfg.fetch(:allow_insecure_http, allow_insecure_http),
                http_getter: cfg.fetch(:http_getter, http_getter),
                clock: @clock
              )
            else
              raise ArgumentError, "issuer entry for '#{iss}' must be a JWKSStore or Hash"
            end
          end
          stores
        end

        def build_default_store(jwks:, jwks_provider:, jwks_uri:, ttl_seconds:, min_refresh_interval_seconds:, allow_insecure_http:, http_getter:)
          return nil if jwks.nil? && jwks_provider.nil? && jwks_uri.nil? && !@issuer_stores.nil?

          JWKSStore.new(
            jwks: jwks,
            jwks_provider: jwks_provider,
            jwks_uri: jwks_uri,
            ttl_seconds: ttl_seconds,
            min_refresh_interval_seconds: min_refresh_interval_seconds,
            allow_insecure_http: allow_insecure_http,
            http_getter: http_getter,
            clock: @clock
          )
        end

        def resolve_store(issuer)
          if !@issuer_stores.nil?
            return nil unless issuer.is_a?(String) && !issuer.empty?

            return @issuer_stores[issuer]
          end

          @jwks_store
        end

        def valid_type?(typ)
          return true if typ.nil? || @allowed_types.nil?
          return false unless typ.is_a?(String)

          @allowed_types.include?(typ.strip.downcase)
        end

        def valid_timestamps?(payload, now)
          exp = payload["exp"]
          return false unless exp.is_a?(Numeric)
          return false if now > exp + @leeway_seconds

          nbf = payload["nbf"]
          if !nbf.nil?
            return false unless nbf.is_a?(Numeric)
            return false if now + @leeway_seconds < nbf
          end

          iat = payload["iat"]
          if !iat.nil?
            return false unless iat.is_a?(Numeric)
            return false if iat > now + @leeway_seconds
            if !@max_token_age_seconds.nil? && (now - iat) > (@max_token_age_seconds + @leeway_seconds)
              return false
            end
          end

          true
        end

        def jti_revoked?(jti)
          return false if @revoked_jti.nil? || jti.nil?

          !!@revoked_jti.call(jti.to_s)
        end

        def decode_json_segment(segment)
          raw = Base64URL.decode(segment)
          return nil if raw.nil?

          parsed = JSON.parse(raw)
          parsed.is_a?(Hash) ? parsed : nil
        rescue JSON::ParserError
          nil
        end
      end

      # Chains multiple authenticators (e.g., TokenIssuer -> OIDCVerifier -> BearerTokenAuthenticator)
      # and returns the first resolved Principal / auth hash.
      class CompositeAuthenticator
        def initialize(authenticators)
          @authenticators = Array(authenticators).freeze
        end

        def call(token, env = nil)
          @authenticators.each do |auth|
            result = invoke(auth, token, env)
            return result unless result.nil?
          end
          nil
        end

        def verify_with_metadata(token, env = nil)
          @authenticators.each do |auth|
            result = invoke_with_metadata(auth, token, env)
            return result unless result.nil?
          end
          nil
        end

        private

        def invoke_with_metadata(auth, token, env)
          if auth.respond_to?(:verify_with_metadata)
            method_obj = auth.method(:verify_with_metadata)
            positional_count = method_obj.parameters.count { |type, _| type == :req || type == :opt }
            has_rest = method_obj.parameters.any? { |type, _| type == :rest }
            res = (has_rest || positional_count >= 2) ? auth.verify_with_metadata(token, env) : auth.verify_with_metadata(token)
            return res if res.is_a?(VerifiedToken)
            return VerifiedToken.new(principal: res) if res.is_a?(Core::Principal)

            return nil
          end

          res = invoke(auth, token, env)
          return res if res.is_a?(VerifiedToken)
          return VerifiedToken.new(principal: res) if res.is_a?(Core::Principal)

          nil
        end

        def invoke(auth, token, env)
          arity = auth.respond_to?(:arity) ? auth.arity : auth.method(:call).arity
          if arity == 1
            auth.call(token)
          else
            auth.call(token, env)
          end
        end
      end

      # Scoped API Token authenticator that stores ONLY SHA-256 token digests
      # and uses constant-time comparison, supporting expiration and revocation.
      class BearerTokenAuthenticator
        def initialize(clock: nil)
          @clock = clock || -> { Time.now.to_i }
          @records = {} # token_id => { digest:, principal:, expires_at: }
          @mutex = Mutex.new
        end

        def register(token_id:, raw_token:, principal:, expires_at: nil)
          digest = Digest::SHA256.hexdigest(raw_token.to_s)
          @mutex.synchronize do
            @records[token_id.to_s] = {
              digest: digest,
              principal: principal,
              expires_at: expires_at
            }
          end
          token_id.to_s
        end

        def revoke(token_id)
          @mutex.synchronize do
            !@records.delete(token_id.to_s).nil?
          end
        end

        def registered_digests
          @mutex.synchronize do
            @records.values.map { |r| r[:digest] }
          end
        end

        def call(raw_token)
          verify_with_metadata(raw_token)&.principal
        end

        def verify_with_metadata(raw_token, _env = nil)
          return nil unless raw_token.is_a?(String) && !raw_token.empty?

          candidate = Digest::SHA256.hexdigest(raw_token)
          now = @clock.call
          matched = nil

          @mutex.synchronize do
            @records.each_value do |rec|
              if OpenSSL.fixed_length_secure_compare(rec[:digest], candidate)
                matched = rec
              end
            end
          end

          return nil if matched.nil?
          return nil if !matched[:expires_at].nil? && now > matched[:expires_at]

          VerifiedToken.new(
            principal: matched[:principal],
            expires_at: matched[:expires_at],
            claims: nil,
            self_issued: false
          )
        end
      end
    end
  end
end
