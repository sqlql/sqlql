# frozen_string_literal: true

require "openssl"
require_relative "error"

module SQLQL
  module Adapters
    module HTTPSignature
      # Key material bound to exactly one RFC 9421 algorithm.
      #
      # The algorithm is a property of the key, never of the incoming
      # request: a signature's `alg` parameter can only confirm it (RFC 9421
      # Section 3.2 step 6, Section 7.3.6). Supported algorithms are
      # `ed25519` and `ecdsa-p256-sha256`, both via stdlib OpenSSL.
      class Key
        ED25519 = "ed25519"
        ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
        P256_CURVE = "prime256v1"
        P256_FIELD_BYTES = 32

        attr_reader :keyid, :algorithm

        def self.from_pem(keyid:, pem:)
          new(keyid: keyid, pkey: OpenSSL::PKey.read(pem))
        rescue OpenSSL::PKey::PKeyError, ArgumentError
          raise Error.new(:unsupported_key, "unreadable key")
        end

        # Public keys only; a JWKS is how verification keys are distributed.
        def self.from_jwk(jwk)
          raise Error.new(:unsupported_key, "JWK must be a Hash") unless jwk.is_a?(Hash)

          pkey = case [jwk["kty"], jwk["crv"]]
          when %w[OKP Ed25519]
            OpenSSL::PKey.new_raw_public_key("ED25519", decode_base64url(jwk["x"]))
          when %w[EC P-256]
            p256_public_key(decode_base64url(jwk["x"]), decode_base64url(jwk["y"]))
          else
            raise Error.new(:unsupported_key, "unsupported JWK key type")
          end
          new(keyid: jwk["kid"], pkey: pkey)
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error, ArgumentError
          raise Error.new(:unsupported_key, "unreadable JWK")
        end

        def self.decode_base64url(value)
          unless value.is_a?(String) && /\A[A-Za-z0-9\-_]+\z/.match?(value)
            raise Error.new(:unsupported_key, "invalid base64url value")
          end

          value.tr("-_", "+/").ljust((value.length + 3) / 4 * 4, "=").unpack1("m0")
        end

        def self.p256_public_key(x_bytes, y_bytes)
          point = "\x04".b + x_bytes.rjust(P256_FIELD_BYTES, "\x00".b) + y_bytes.rjust(P256_FIELD_BYTES, "\x00".b)
          spki = OpenSSL::ASN1::Sequence.new(
            [
              OpenSSL::ASN1::Sequence.new(
                [
                  OpenSSL::ASN1::ObjectId.new("1.2.840.10045.2.1"),
                  OpenSSL::ASN1::ObjectId.new("1.2.840.10045.3.1.7")
                ]
              ),
              OpenSSL::ASN1::BitString.new(point)
            ]
          )
          OpenSSL::PKey.read(spki.to_der)
        end

        def initialize(keyid:, pkey:)
          unless keyid.is_a?(String) && !keyid.empty?
            raise Error.new(:unsupported_key, "keyid must be a non-empty String")
          end

          @keyid = keyid
          @pkey = pkey
          @algorithm = detect_algorithm(pkey)
        end

        def private?
          if @algorithm == ED25519
            @pkey.raw_private_key
            true
          else
            @pkey.private?
          end
        rescue OpenSSL::PKey::PKeyError
          false
        end

        # Returns the raw signature bytes that go in the Signature field.
        def sign(data)
          raise Error.new(:unsupported_key, "key #{@keyid} has no private part") unless private?

          if @algorithm == ED25519
            @pkey.sign(nil, data)
          else
            der_to_raw_ecdsa(@pkey.sign(OpenSSL::Digest.new("SHA256"), data))
          end
        end

        def verify(signature, data)
          if @algorithm == ED25519
            @pkey.verify(nil, signature, data)
          else
            return false unless signature.bytesize == P256_FIELD_BYTES * 2

            @pkey.verify(OpenSSL::Digest.new("SHA256"), raw_to_der_ecdsa(signature), data)
          end
        rescue OpenSSL::PKey::PKeyError
          false
        end

        private

        def detect_algorithm(pkey)
          if pkey.is_a?(OpenSSL::PKey::EC)
            return ECDSA_P256_SHA256 if pkey.group.curve_name == P256_CURVE
          elsif pkey.respond_to?(:oid) && pkey.oid == "ED25519"
            return ED25519
          end
          raise Error.new(:unsupported_key, "only Ed25519 and ECDSA P-256 keys are supported")
        end

        # RFC 9421 Section 3.3.4: ECDSA signatures travel as fixed-width
        # r || s, not the ASN.1 DER structure OpenSSL produces.
        def der_to_raw_ecdsa(der)
          OpenSSL::ASN1.decode(der).value.map do |integer|
            integer.value.to_s(2).rjust(P256_FIELD_BYTES, "\x00".b)
          end.join
        end

        def raw_to_der_ecdsa(raw)
          OpenSSL::ASN1::Sequence.new(
            [
              OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(raw.byteslice(0, P256_FIELD_BYTES), 2)),
              OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(raw.byteslice(P256_FIELD_BYTES, P256_FIELD_BYTES), 2))
            ]
          ).to_der
        end
      end

      # keyid -> Key lookup over a fixed set. Anything responding to
      # `call(keyid)` and returning a Key or nil can stand in for it (for
      # example a JWKS-backed resolver).
      class StaticKeyResolver
        def initialize(keys)
          @keys = keys.to_h { |key| [key.keyid, key] }.freeze
        end

        def call(keyid)
          @keys[keyid]
        end
      end
    end
  end
end
