# frozen_string_literal: true

require "json"
require "securerandom"
require_relative "../../core/principal"
require_relative "jwks"
require_relative "verified_token"

module SQLQL
  module Adapters
    module Auth
      # Immutable representation of a newly issued SQLQL JWT token.
      class IssuedToken
        attr_reader :access_token, :issued_token_type, :token_type, :expires_in,
                    :scope, :jti, :expires_at

        def initialize(access_token:, issued_token_type:, expires_in:, jti:, expires_at:, scope: nil, token_type: "Bearer")
          @access_token = access_token
          @issued_token_type = issued_token_type
          @token_type = token_type
          @expires_in = expires_in
          @scope = scope
          @jti = jti
          @expires_at = expires_at
        end

        def to_h
          hash = {
            "access_token" => @access_token,
            "issued_token_type" => @issued_token_type,
            "token_type" => @token_type,
            "expires_in" => @expires_in
          }
          hash["scope"] = @scope unless @scope.nil? || @scope.empty?
          hash
        end
      end

      # Issues and verifies short-lived SQLQL-scoped JWT access tokens (RFC 9068
      # `at+jwt` with RFC 8693 `act` delegation claims) and publishes public JWKS
      # and OIDC/OAuth discovery metadata.
      class TokenIssuer
        TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
        TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
        GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
        CONTEXT_KEY_PATTERN = /\A[a-zA-Z_][a-zA-Z0-9_]*\z/
        RESERVED_CLAIMS = %w[iss sub aud iat nbf exp jti sqlql_role sqlql_ctx act scope].freeze

        attr_reader :issuer, :audience, :signing_key, :default_ttl_seconds, :max_ttl_seconds, :clock

        def initialize(
          issuer:,
          signing_key:,
          audience: nil,
          verification_keys: [],
          default_ttl_seconds: 300,
          max_ttl_seconds: 900,
          leeway_seconds: 30,
          allowed_context_keys: nil,
          revoked_jti: nil,
          clock: nil
        )
          raise ArgumentError, "issuer must be a non-empty String" unless issuer.is_a?(String) && !issuer.strip.empty?
          raise ArgumentError, "signing_key must be a private JWK::Key" unless signing_key.is_a?(JWK::Key) && signing_key.private?
          unless default_ttl_seconds.is_a?(Integer) && default_ttl_seconds > 0
            raise ArgumentError, "default_ttl_seconds must be a positive Integer"
          end
          unless max_ttl_seconds.is_a?(Integer) && max_ttl_seconds >= default_ttl_seconds
            raise ArgumentError, "max_ttl_seconds must be >= default_ttl_seconds"
          end

          @issuer = issuer.strip
          @audience = (audience || @issuer).to_s
          @signing_key = signing_key
          @verification_keys = Array(verification_keys).map do |k|
            raise ArgumentError, "verification_keys must contain JWK::Key instances" unless k.is_a?(JWK::Key)

            k.public_key
          end
          @default_ttl_seconds = default_ttl_seconds
          @max_ttl_seconds = max_ttl_seconds
          @leeway_seconds = leeway_seconds
          @allowed_context_keys = allowed_context_keys.nil? ? nil : allowed_context_keys.map(&:to_s)
          @revoked_jti = revoked_jti
          @clock = clock || -> { Time.now.to_i }
        end

        def issue(
          principal:,
          audience: nil,
          scope: nil,
          ttl_seconds: nil,
          max_expires_at: nil,
          now: nil,
          act: nil,
          issued_token_type: TOKEN_TYPE_ACCESS,
          extra_claims: nil
        )
          raise ArgumentError, "principal must be a SQLQL::Core::Principal" unless principal.is_a?(Core::Principal)

          current_time = (now.nil? ? @clock.call : now).to_i
          ttl = resolve_ttl(ttl_seconds)
          exp = current_time + ttl

          unless max_expires_at.nil?
            raise ArgumentError, "max_expires_at must be Numeric" unless max_expires_at.is_a?(Numeric)

            max_exp = max_expires_at.floor
            raise ArgumentError, "max_expires_at must be in the future" if max_exp <= current_time

            if max_exp < exp
              exp = max_exp
              ttl = exp - current_time
            end
          end

          jti = SecureRandom.uuid
          target_aud = (audience.nil? || audience.to_s.empty?) ? @audience : audience.to_s

          sub, effective_act = resolve_subject_and_actor(principal, act)

          header = {
            "alg" => @signing_key.effective_alg,
            "typ" => issued_token_type == TOKEN_TYPE_JWT ? "JWT" : "at+jwt"
          }
          header["kid"] = @signing_key.kid unless @signing_key.kid.nil?

          payload = {
            "iss" => @issuer,
            "sub" => sub,
            "aud" => target_aud,
            "iat" => current_time,
            "nbf" => current_time,
            "exp" => exp,
            "jti" => jti
          }
          payload["sqlql_role"] = principal.role unless principal.role.nil?

          ctx = serialize_context(principal.context)
          payload["sqlql_ctx"] = ctx unless ctx.empty?
          payload["scope"] = scope.to_s unless scope.nil? || scope.to_s.empty?
          payload["act"] = effective_act unless effective_act.nil?

          if extra_claims.is_a?(Hash)
            extra_claims.each do |k, v|
              key_str = k.to_s
              next if RESERVED_CLAIMS.include?(key_str)

              payload[key_str] = v
            end
          end

          encoded_header = Base64URL.encode(JSON.generate(header))
          encoded_payload = Base64URL.encode(JSON.generate(payload))
          signing_input = "#{encoded_header}.#{encoded_payload}"
          signature = @signing_key.sign(signing_input)
          jwt = "#{signing_input}.#{Base64URL.encode(signature)}"

          IssuedToken.new(
            access_token: jwt,
            issued_token_type: issued_token_type,
            expires_in: ttl,
            jti: jti,
            expires_at: exp,
            scope: payload["scope"]
          )
        end

        def call(token)
          verify(token)
        end

        def verify(token, expected_audience: nil)
          verify_with_metadata(token, expected_audience: expected_audience)&.principal
        end

        def verify_with_metadata(token, _env = nil, expected_audience: nil)
          payload = verify_payload(token, expected_audience: expected_audience)
          return nil if payload.nil?

          principal = principal_from_payload(payload)
          return nil if principal.nil?

          VerifiedToken.new(
            principal: principal,
            expires_at: payload["exp"],
            claims: payload,
            self_issued: true
          )
        end

        # Returns decoded verified payload hash (useful for reading `act`, `scope`, `jti`).
        def verify_payload(token, expected_audience: nil)
          return nil unless token.is_a?(String)

          parts = token.split(".", -1)
          return nil unless parts.length == 3

          header = decode_json_segment(parts[0])
          payload = decode_json_segment(parts[1])
          signature = Base64URL.decode(parts[2])
          return nil if header.nil? || payload.nil? || signature.nil?

          alg = header["alg"]
          return nil unless JWK::SUPPORTED_ALGORITHMS.include?(alg)

          typ = header["typ"]
          return nil unless typ.is_a?(String) && %w[at+jwt application/at+jwt jwt].include?(typ.downcase)

          return nil unless payload["iss"] == @issuer
          return nil unless audience_matches?(payload["aud"], expected_audience || @audience)

          now = @clock.call
          return nil unless valid_timestamps?(payload, now)
          return nil if !@revoked_jti.nil? && !payload["jti"].nil? && @revoked_jti.call(payload["jti"].to_s)

          keys = find_verification_keys(kid: header["kid"], alg: alg)
          return nil if keys.empty?
          return nil unless keys.any? { |key| key.verify("#{parts[0]}.#{parts[1]}", signature) }

          payload
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError
          nil
        end

        def principal_from_payload(payload)
          sub = payload["sub"]
          return nil unless sub.is_a?(String) && !sub.empty?

          act = payload["act"]
          if act.is_a?(Hash)
            actor_sub = act["sub"]
            return nil unless actor_sub.is_a?(String) && !actor_sub.empty?

            actor = actor_sub
            acting_for = sub
          elsif !act.nil?
            return nil
          else
            actor = sub
            acting_for = nil
          end

          role = payload["sqlql_role"]
          return nil if !role.nil? && !role.is_a?(String)

          ctx = deserialize_context(payload["sqlql_ctx"])
          return nil if ctx.nil?

          Core::Principal.new(
            actor: actor,
            role: role,
            context: ctx,
            acting_for: acting_for,
            auth_method: :oidc_exchange
          )
        end

        def jwks
          { "keys" => all_public_keys.map(&:to_public_jwk) }
        end

        # There is no authorization endpoint and no ID token is issued; the
        # empty/default lists are there because RFC 8414 and OIDC Discovery
        # require the fields. token_endpoint_auth_methods: nil omits the field.
        def openid_configuration(token_endpoint: nil, jwks_uri: nil, token_endpoint_auth_methods: ["none"])
          base = @issuer.chomp("/")
          algs = all_public_keys.map(&:effective_alg).uniq
          config = {
            "issuer" => @issuer,
            "jwks_uri" => jwks_uri || "#{base}/.well-known/jwks.json",
            "response_types_supported" => [],
            "subject_types_supported" => ["public"],
            "id_token_signing_alg_values_supported" => algs,
            "grant_types_supported" => token_endpoint.nil? ? [] : [GRANT_TYPE_TOKEN_EXCHANGE]
          }
          unless token_endpoint.nil?
            config["token_endpoint"] = token_endpoint
            unless token_endpoint_auth_methods.nil?
              config["token_endpoint_auth_methods_supported"] = token_endpoint_auth_methods
            end
          end
          config
        end

        private

        def all_public_keys
          [@signing_key.public_key] + @verification_keys
        end

        def find_verification_keys(kid:, alg:)
          candidates = all_public_keys
          candidates = candidates.select { |k| k.kid == kid } unless kid.nil?
          candidates.select { |k| k.matches_alg?(alg) }
        end

        def resolve_ttl(requested)
          return @default_ttl_seconds if requested.nil?

          ttl = requested.to_i
          ttl = 1 if ttl < 1
          ttl > @max_ttl_seconds ? @max_ttl_seconds : ttl
        end

        def resolve_subject_and_actor(principal, explicit_act)
          if !explicit_act.nil?
            sub = principal.acting_for || principal.actor
            return [sub, explicit_act]
          end

          if !principal.acting_for.nil? && !principal.acting_for.empty?
            return [principal.acting_for, { "sub" => principal.actor }]
          end

          [principal.actor, nil]
        end

        def serialize_context(context)
          return {} unless context.is_a?(Hash)

          out = {}
          context.each do |k, v|
            key_str = k.to_s
            next unless CONTEXT_KEY_PATTERN.match?(key_str)
            next if !@allowed_context_keys.nil? && !@allowed_context_keys.include?(key_str)
            next unless safe_context_value?(v)

            out[key_str] = v
          end
          out
        end

        def deserialize_context(raw)
          return {} if raw.nil?
          return nil unless raw.is_a?(Hash)

          out = {}
          raw.each do |k, v|
            return nil unless k.is_a?(String) && CONTEXT_KEY_PATTERN.match?(k)
            return nil if !@allowed_context_keys.nil? && !@allowed_context_keys.include?(k)
            return nil unless safe_context_value?(v)

            out[k.to_sym] = v
          end
          out
        end

        def safe_context_value?(val)
          case val
          when String, Integer, Float, TrueClass, FalseClass, NilClass
            true
          when Array
            val.all? { |item| item.is_a?(String) || item.is_a?(Integer) || item.is_a?(Float) || item == true || item == false }
          else
            false
          end
        end

        def audience_matches?(aud, expected)
          return false if expected.nil? || expected.empty?

          if aud.is_a?(Array)
            aud.include?(expected)
          else
            aud == expected
          end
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
          end

          true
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
    end
  end
end
