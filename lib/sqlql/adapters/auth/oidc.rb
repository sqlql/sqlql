# frozen_string_literal: true

require "digest"
require "json"
require "net/http"
require "openssl"
require "uri"
require_relative "../../core/principal"

module SQLQL
  module Adapters
    module Auth
      # Verifies OIDC / Workload Identity Federation (WIF) JWTs against a JWKS
      # endpoint or provider (supporting RS256 and ES256 via Ruby stdlib OpenSSL)
      # and resolves verified claims through Core::TrustPolicy into a Principal.
      class OIDCVerifier
        ALLOWED_ALGORITHMS = %w[RS256 ES256].freeze

        def initialize(
          trust_policy:,
          jwks_uri: nil,
          jwks_provider: nil,
          jwks: nil,
          jwks_ttl_seconds: 300,
          leeway_seconds: 30,
          clock: nil
        )
          @trust_policy = trust_policy
          @jwks_uri = jwks_uri
          @jwks_provider = jwks_provider
          @static_jwks = jwks
          @jwks_ttl_seconds = jwks_ttl_seconds
          @leeway_seconds = leeway_seconds
          @clock = clock || -> { Time.now.to_i }
          @cached_keys = nil
          @cached_at = nil
          @mutex = Mutex.new
        end

        def call(token)
          verify(token)
        end

        def verify(token)
          return nil unless token.is_a?(String)

          parts = token.split(".")
          return nil unless parts.length == 3

          header = decode_json_segment(parts[0])
          payload = decode_json_segment(parts[1])
          signature = decode_base64url(parts[2])
          return nil if header.nil? || payload.nil? || signature.nil?

          alg = header["alg"]
          return nil unless ALLOWED_ALGORITHMS.include?(alg)

          now = @clock.call
          return nil unless valid_timestamps?(payload, now)

          signing_input = "#{parts[0]}.#{parts[1]}"
          key = find_key(header["kid"], alg)
          return nil if key.nil?
          return nil unless verify_signature(key, alg, signing_input, signature)

          claims = Core::VerifiedClaims.new(
            issuer: payload["iss"].to_s,
            subject: payload["sub"].to_s,
            audience: payload["aud"],
            claims: payload,
            expires_at: payload["exp"]
          )
          @trust_policy.resolve(claims)
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError
          nil
        end

        def clear_cache!
          @mutex.synchronize do
            @cached_keys = nil
            @cached_at = nil
          end
        end

        private

        def valid_timestamps?(payload, now)
          exp = payload["exp"]
          return false unless exp.is_a?(Numeric)
          return false if now > exp + @leeway_seconds

          nbf = payload["nbf"]
          if !nbf.nil?
            return false unless nbf.is_a?(Numeric)
            return false if now + @leeway_seconds < nbf
          end

          true
        end

        def find_key(kid, alg)
          keys = current_keys
          candidates = if kid.nil?
            keys
          else
            keys.select { |entry| entry[:kid] == kid }
          end

          entry = candidates.find { |e| e[:alg].nil? || e[:alg] == alg }
          entry ? entry[:pkey] : nil
        end

        def current_keys
          @mutex.synchronize do
            now = @clock.call
            if @cached_keys.nil? || (@static_jwks.nil? && (@cached_at.nil? || (now - @cached_at) >= @jwks_ttl_seconds))
              raw_jwks = fetch_jwks
              @cached_keys = parse_jwks(raw_jwks)
              @cached_at = now
            end
            @cached_keys
          end
        end

        def fetch_jwks
          return @static_jwks unless @static_jwks.nil?
          return @jwks_provider.call unless @jwks_provider.nil?
          return { "keys" => [] } if @jwks_uri.nil?

          uri = URI.parse(@jwks_uri)
          res = Net::HTTP.get_response(uri)
          return { "keys" => [] } unless res.is_a?(Net::HTTPSuccess)

          JSON.parse(res.body)
        end

        def parse_jwks(jwks_hash)
          return [] unless jwks_hash.is_a?(Hash) && jwks_hash["keys"].is_a?(Array)

          parsed = []
          jwks_hash["keys"].each do |jwk|
            next unless jwk.is_a?(Hash)

            pkey = build_pkey_from_jwk(jwk)
            next if pkey.nil?

            parsed << { kid: jwk["kid"], alg: jwk["alg"], pkey: pkey }
          end
          parsed
        end

        def build_pkey_from_jwk(jwk)
          case jwk["kty"]
          when "RSA"
            n_bytes = decode_base64url(jwk["n"])
            e_bytes = decode_base64url(jwk["e"])
            return nil if n_bytes.nil? || e_bytes.nil?

            asn1 = OpenSSL::ASN1::Sequence.new([
              OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(n_bytes, 2)),
              OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(e_bytes, 2))
            ])
            OpenSSL::PKey::RSA.new(asn1.to_der)
          when "EC"
            return nil unless jwk["crv"] == "P-256"

            x_bytes = decode_base64url(jwk["x"])
            y_bytes = decode_base64url(jwk["y"])
            return nil if x_bytes.nil? || y_bytes.nil?

            point_bytes = "\x04".b + x_bytes.rjust(32, "\x00".b) + y_bytes.rjust(32, "\x00".b)
            spki = OpenSSL::ASN1::Sequence.new([
              OpenSSL::ASN1::Sequence.new([
                OpenSSL::ASN1::ObjectId.new("1.2.840.10045.2.1"),
                OpenSSL::ASN1::ObjectId.new("1.2.840.10045.3.1.7")
              ]),
              OpenSSL::ASN1::BitString.new(point_bytes)
            ])
            OpenSSL::PKey.read(spki.to_der)
          end
        end

        def verify_signature(pkey, alg, signing_input, signature)
          digest = OpenSSL::Digest::SHA256.new
          case alg
          when "RS256"
            pkey.verify(digest, signature, signing_input)
          when "ES256"
            return false unless signature.bytesize == 64

            r = OpenSSL::BN.new(signature.byteslice(0, 32), 2)
            s = OpenSSL::BN.new(signature.byteslice(32, 32), 2)
            der_sig = OpenSSL::ASN1::Sequence.new([
              OpenSSL::ASN1::Integer.new(r),
              OpenSSL::ASN1::Integer.new(s)
            ]).to_der
            pkey.verify(digest, der_sig, signing_input)
          else
            false
          end
        end

        def decode_json_segment(segment)
          raw = decode_base64url(segment)
          return nil if raw.nil?

          parsed = JSON.parse(raw)
          parsed.is_a?(Hash) ? parsed : nil
        rescue JSON::ParserError
          nil
        end

        def decode_base64url(str)
          return nil unless str.is_a?(String)
          return nil unless /\A[A-Za-z0-9\-_]+\z/.match?(str)

          padded = str.tr("-_", "+/")
          rem = padded.length % 4
          return nil if rem == 1

          padded += "=" * (4 - rem) unless rem == 0
          padded.unpack1("m0")
        rescue ArgumentError
          nil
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

          matched[:principal]
        end
      end
    end
  end
end
