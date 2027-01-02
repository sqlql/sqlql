# frozen_string_literal: true

require "json"
require "net/http"
require "openssl"
require "securerandom"
require "uri"
require "zlib"

module SQLQL
  module Adapters
    module Auth
      module Base64URL
        module_function

        def encode(bytes)
          [bytes.to_s.b].pack("m0").tr("+/", "-_").delete("=")
        end

        def decode(str)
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

      # Pure-OpenSSL JWK representation and signing/verification helpers for
      # RS256 (RSA), ES256 (ECDSA P-256), and EdDSA (Ed25519).
      module JWK
        SUPPORTED_ALGORITHMS = %w[RS256 ES256 EdDSA].freeze
        ED25519_OID = "1.3.101.112"
        EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1"
        PRIME256V1_OID = "1.2.840.10045.3.1.7"

        class Key
          attr_reader :kid, :alg, :pkey, :use

          def self.generate(alg = "EdDSA", kid: nil)
            alg_str = alg.to_s
            pkey = case alg_str
            when "EdDSA"
              OpenSSL::PKey.generate_key("ED25519")
            when "ES256"
              OpenSSL::PKey::EC.generate("prime256v1")
            when "RS256"
              OpenSSL::PKey::RSA.generate(2048)
            else
              raise ArgumentError, "unsupported JWK algorithm: #{alg_str}"
            end

            from_pkey(pkey, kid: kid || SecureRandom.hex(8), alg: alg_str)
          end

          def self.from_pkey(pkey, kid:, alg: nil, use: "sig")
            inferred = infer_algorithm(pkey)
            raise ArgumentError, "unsupported key type for JWK" if inferred.nil?

            chosen_alg = alg.nil? ? inferred : alg.to_s
            unless chosen_alg == inferred
              raise ArgumentError, "algorithm '#{chosen_alg}' does not match key type (expected '#{inferred}')"
            end

            new(kid: kid, alg: chosen_alg, pkey: pkey, use: use)
          end

          def self.from_jwk(jwk)
            return nil unless jwk.is_a?(Hash)

            use = jwk["use"]
            return nil if !use.nil? && use != "sig"

            alg = jwk["alg"]
            return nil if !alg.nil? && !SUPPORTED_ALGORITHMS.include?(alg)

            pkey, inferred_alg = build_pkey_from_jwk(jwk)
            return nil if pkey.nil?
            return nil if !alg.nil? && alg != inferred_alg

            new(kid: jwk["kid"], alg: alg, pkey: pkey, use: use || "sig", key_alg: inferred_alg)
          rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError
            nil
          end

          def self.infer_algorithm(pkey)
            if pkey.is_a?(OpenSSL::PKey::RSA)
              "RS256"
            elsif pkey.is_a?(OpenSSL::PKey::EC)
              pkey.group&.curve_name == "prime256v1" ? "ES256" : nil
            elsif pkey.respond_to?(:oid) && pkey.oid == "ED25519"
              "EdDSA"
            end
          end

          def self.build_pkey_from_jwk(jwk)
            case jwk["kty"]
            when "RSA"
              n_bytes = Base64URL.decode(jwk["n"])
              e_bytes = Base64URL.decode(jwk["e"])
              return [nil, nil] if n_bytes.nil? || e_bytes.nil?

              asn1 = OpenSSL::ASN1::Sequence.new([
                OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(n_bytes, 2)),
                OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(e_bytes, 2))
              ])
              [OpenSSL::PKey::RSA.new(asn1.to_der), "RS256"]
            when "EC"
              return [nil, nil] unless jwk["crv"] == "P-256"

              x_bytes = Base64URL.decode(jwk["x"])
              y_bytes = Base64URL.decode(jwk["y"])
              return [nil, nil] if x_bytes.nil? || y_bytes.nil?
              return [nil, nil] if x_bytes.bytesize > 32 || y_bytes.bytesize > 32

              point_bytes = "\x04".b + x_bytes.rjust(32, "\x00".b) + y_bytes.rjust(32, "\x00".b)
              spki = OpenSSL::ASN1::Sequence.new([
                OpenSSL::ASN1::Sequence.new([
                  OpenSSL::ASN1::ObjectId.new(EC_PUBLIC_KEY_OID),
                  OpenSSL::ASN1::ObjectId.new(PRIME256V1_OID)
                ]),
                OpenSSL::ASN1::BitString.new(point_bytes)
              ])
              [OpenSSL::PKey.read(spki.to_der), "ES256"]
            when "OKP"
              return [nil, nil] unless jwk["crv"] == "Ed25519"

              x_bytes = Base64URL.decode(jwk["x"])
              return [nil, nil] if x_bytes.nil? || x_bytes.bytesize != 32

              spki = OpenSSL::ASN1::Sequence.new([
                OpenSSL::ASN1::Sequence.new([
                  OpenSSL::ASN1::ObjectId.new(ED25519_OID)
                ]),
                OpenSSL::ASN1::BitString.new(x_bytes)
              ])
              [OpenSSL::PKey.read(spki.to_der), "EdDSA"]
            else
              [nil, nil]
            end
          end

          def initialize(kid:, alg:, pkey:, use: "sig", key_alg: nil)
            @kid = kid.nil? ? nil : kid.to_s
            @alg = alg.nil? ? nil : alg.to_s
            @key_alg = key_alg || @alg || self.class.infer_algorithm(pkey)
            @pkey = pkey
            @use = use
          end

          def effective_alg
            @alg || @key_alg
          end

          def matches_alg?(requested_alg)
            return false unless SUPPORTED_ALGORITHMS.include?(requested_alg)
            return false unless @key_alg == requested_alg

            @alg.nil? || @alg == requested_alg
          end

          def private?
            if @pkey.respond_to?(:private?)
              @pkey.private?
            elsif @pkey.respond_to?(:private_key?)
              @pkey.private_key?
            else
              @pkey.private_to_der
              true
            end
          rescue OpenSSL::PKey::PKeyError
            false
          end

          def public_key
            pub_pkey = OpenSSL::PKey.read(@pkey.public_to_der)
            self.class.new(kid: @kid, alg: @alg, pkey: pub_pkey, use: @use, key_alg: @key_alg)
          end

          def to_public_jwk
            base = { "use" => @use, "alg" => effective_alg }
            base["kid"] = @kid unless @kid.nil?

            case @key_alg
            when "RS256"
              pub = OpenSSL::PKey.read(@pkey.public_to_der)
              base.merge(
                "kty" => "RSA",
                "n" => Base64URL.encode(pub.n.to_s(2)),
                "e" => Base64URL.encode(pub.e.to_s(2))
              )
            when "ES256"
              spki = OpenSSL::ASN1.decode(@pkey.public_to_der)
              point = spki.value[1].value
              unless point.bytesize == 65 && point.getbyte(0) == 0x04
                raise OpenSSL::PKey::PKeyError, "unexpected uncompressed P-256 point format"
              end

              base.merge(
                "kty" => "EC",
                "crv" => "P-256",
                "x" => Base64URL.encode(point.byteslice(1, 32)),
                "y" => Base64URL.encode(point.byteslice(33, 32))
              )
            when "EdDSA"
              spki = OpenSSL::ASN1.decode(@pkey.public_to_der)
              raw_pub = spki.value[1].value
              unless raw_pub.bytesize == 32
                raise OpenSSL::PKey::PKeyError, "unexpected Ed25519 public key length"
              end

              base.merge(
                "kty" => "OKP",
                "crv" => "Ed25519",
                "x" => Base64URL.encode(raw_pub)
              )
            else
              raise ArgumentError, "unsupported key algorithm: #{@key_alg}"
            end
          end

          def sign(signing_input)
            raise ArgumentError, "cannot sign with a public-only key" unless private?

            case effective_alg
            when "RS256"
              @pkey.sign(OpenSSL::Digest::SHA256.new, signing_input)
            when "ES256"
              der_sig = @pkey.sign(OpenSSL::Digest::SHA256.new, signing_input)
              der_to_raw_es256(der_sig)
            when "EdDSA"
              @pkey.sign(nil, signing_input)
            else
              raise ArgumentError, "unsupported signing algorithm: #{effective_alg}"
            end
          end

          def verify(signing_input, signature)
            return false unless signature.is_a?(String)

            case effective_alg
            when "RS256"
              @pkey.verify(OpenSSL::Digest::SHA256.new, signature, signing_input)
            when "ES256"
              return false unless signature.bytesize == 64

              r = OpenSSL::BN.new(signature.byteslice(0, 32), 2)
              s = OpenSSL::BN.new(signature.byteslice(32, 32), 2)
              der_sig = OpenSSL::ASN1::Sequence.new([
                OpenSSL::ASN1::Integer.new(r),
                OpenSSL::ASN1::Integer.new(s)
              ]).to_der
              @pkey.verify(OpenSSL::Digest::SHA256.new, der_sig, signing_input)
            when "EdDSA"
              return false unless signature.bytesize == 64

              @pkey.verify(nil, signature, signing_input)
            else
              false
            end
          rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError
            false
          end

          private

          def der_to_raw_es256(der_sig)
            seq = OpenSSL::ASN1.decode(der_sig)
            r_bytes = seq.value[0].value.to_s(2)
            s_bytes = seq.value[1].value.to_s(2)
            if r_bytes.bytesize > 32 || s_bytes.bytesize > 32
              raise OpenSSL::ASN1::ASN1Error, "ECDSA P-256 signature integer exceeds 32 bytes"
            end

            r_bytes.rjust(32, "\x00".b) + s_bytes.rjust(32, "\x00".b)
          end
        end
      end

      # Thread-safe JWKS store with OIDC Discovery support, TTL caching, and
      # rate-limited key-rotation refresh on unknown `kid`.
      # Designed to be shared across OIDC verification (#8) and HTTP Message Signatures (#12).
      class JWKSStore
        MAX_RESPONSE_BYTES = 1_048_576 # 1 MiB
        # How soon to retry when there are no usable keys at all.
        EMPTY_RETRY_SECONDS = 5

        attr_reader :issuer

        def initialize(
          jwks: nil,
          jwks_provider: nil,
          jwks_uri: nil,
          issuer: nil,
          discover: false,
          ttl_seconds: 300,
          min_refresh_interval_seconds: 30,
          max_stale_seconds: 3600,
          allow_insecure_http: false,
          http_getter: nil,
          open_timeout: 5,
          read_timeout: 5,
          clock: nil
        )
          @static_jwks = jwks
          @jwks_provider = jwks_provider
          @jwks_uri = jwks_uri
          @issuer = issuer.nil? ? nil : issuer.to_s
          @discover = discover
          @ttl_seconds = ttl_seconds
          @min_refresh_interval_seconds = min_refresh_interval_seconds
          @max_stale_seconds = max_stale_seconds
          @allow_insecure_http = allow_insecure_http
          @http_getter = http_getter
          @open_timeout = open_timeout
          @read_timeout = read_timeout
          @clock = clock || -> { Time.now.to_i }

          @cached_keys = nil
          @cached_at = nil
          @last_refresh_attempt_at = nil
          @discovered_jwks_uri = nil
          @mutex = Mutex.new

          if @discover && (@issuer.nil? || @issuer.empty?)
            raise ArgumentError, "issuer is required when discover: true"
          end
        end

        def dynamic?
          @static_jwks.nil?
        end

        def keys(force_refresh: false)
          @mutex.synchronize do
            load_keys_locked(force_refresh: force_refresh)
          end
        end

        def find_key(kid:, alg: nil)
          find_keys(kid: kid, alg: alg).first
        end

        def find_keys(kid:, alg: nil)
          @mutex.synchronize do
            current = load_keys_locked(force_refresh: false)
            found = select_keys(current, kid: kid, alg: alg)
            return found unless found.empty?

            # Key rotation fallback: if an unknown kid arrives, force-refresh once
            # after the cooldown interval has elapsed.
            if dynamic? && !kid.nil? && can_force_refresh_locked?
              refreshed = load_keys_locked(force_refresh: true)
              return select_keys(refreshed, kid: kid, alg: alg)
            end

            []
          end
        end

        def clear_cache!
          @mutex.synchronize do
            @cached_keys = nil
            @cached_at = nil
            @last_refresh_attempt_at = nil
            @discovered_jwks_uri = nil
          end
        end

        private

        def can_force_refresh_locked?
          last_attempt = @last_refresh_attempt_at || @cached_at
          return true if last_attempt.nil?

          (@clock.call - last_attempt) >= @min_refresh_interval_seconds
        end

        # A failed refresh keeps the last good keys for up to max_stale_seconds
        # past their TTL (stale-if-error), so a brief IdP outage does not stop
        # authentication. @cached_at only moves on success.
        def load_keys_locked(force_refresh:)
          now = @clock.call
          expired = @cached_at.nil? || (dynamic? && (now - @cached_at) >= @ttl_seconds)

          if force_refresh || (expired && retry_due?(now))
            @last_refresh_attempt_at = now
            raw_jwks = fetch_jwks_locked
            if jwks_document?(raw_jwks)
              @cached_keys = parse_jwks(raw_jwks)
              @cached_at = now
            end
          end

          @cached_keys = nil if !@cached_at.nil? && too_stale?(now)
          @cached_keys || []
        end

        def too_stale?(now)
          dynamic? && (now - @cached_at) >= (@ttl_seconds + @max_stale_seconds)
        end

        def retry_due?(now)
          return true if @last_refresh_attempt_at.nil? || @last_refresh_attempt_at == @cached_at

          interval = @min_refresh_interval_seconds
          no_keys = @cached_keys.nil? || too_stale?(now)
          interval = EMPTY_RETRY_SECONDS if no_keys && interval > EMPTY_RETRY_SECONDS
          (now - @last_refresh_attempt_at) >= interval
        end

        # An error document served with 200 is a failed fetch, not "no keys".
        def jwks_document?(raw)
          raw.is_a?(Hash) && raw["keys"].is_a?(Array)
        end

        def select_keys(keys, kid:, alg:)
          candidates = if kid.nil?
            keys
          else
            keys.select { |entry| entry.kid == kid }
          end

          if alg.nil?
            candidates
          else
            candidates.select { |entry| entry.matches_alg?(alg) }
          end
        end

        def fetch_jwks_locked
          return @static_jwks unless @static_jwks.nil?
          return @jwks_provider.call unless @jwks_provider.nil?

          target_uri = resolve_jwks_uri_locked
          return nil if target_uri.nil?

          fetch_json(target_uri)
        end

        def resolve_jwks_uri_locked
          return @jwks_uri unless @jwks_uri.nil?
          return nil unless @discover
          return @discovered_jwks_uri unless @discovered_jwks_uri.nil?

          discovery_url = "#{@issuer.chomp('/')}/.well-known/openid-configuration"
          doc = fetch_json(discovery_url)
          return nil unless doc.is_a?(Hash)

          # OpenID Connect Discovery 1.0 Section 4.3: issuer in metadata MUST
          # strictly match the expected issuer identifier.
          return nil unless doc["issuer"] == @issuer

          discovered = doc["jwks_uri"]
          return nil unless discovered.is_a?(String) && !discovered.empty?
          return nil unless allowed_uri?(discovered)

          @discovered_jwks_uri = discovered
        end

        def fetch_json(url)
          return nil unless allowed_uri?(url)

          body = if !@http_getter.nil?
            raw = @http_getter.call(url)
            return raw if raw.is_a?(Hash)

            raw
          else
            http_get(url)
          end

          return nil unless body.is_a?(String)
          return nil if body.bytesize > MAX_RESPONSE_BYTES

          parsed = JSON.parse(body)
          parsed.is_a?(Hash) ? parsed : nil
        rescue JSON::ParserError, URI::InvalidURIError, SocketError, IOError,
               SystemCallError, Timeout::Error, OpenSSL::SSL::SSLError, Zlib::Error,
               Net::ProtocolError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError
          nil
        end

        def allowed_uri?(url)
          uri = URI.parse(url.to_s)
          return false unless uri.is_a?(URI::HTTP)
          return false if uri.host.nil? || uri.host.empty?
          return true if uri.scheme == "https"

          @allow_insecure_http && uri.scheme == "http"
        rescue URI::InvalidURIError
          false
        end

        def http_get(url)
          uri = URI.parse(url)
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = (uri.scheme == "https")
          http.open_timeout = @open_timeout
          http.read_timeout = @read_timeout

          req = Net::HTTP::Get.new(uri.request_uri)
          req["Accept"] = "application/json"
          res = http.request(req)
          return nil unless res.is_a?(Net::HTTPSuccess)

          res.body
        end

        def parse_jwks(jwks_hash)
          parsed = []
          jwks_hash["keys"].each do |jwk|
            key = JWK::Key.from_jwk(jwk)
            parsed << key unless key.nil?
          end
          parsed
        end
      end
    end
  end
end
