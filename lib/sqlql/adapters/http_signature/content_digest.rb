# frozen_string_literal: true

require "openssl"
require_relative "structured_fields"

module SQLQL
  module Adapters
    module HTTPSignature
      # Content-Digest (RFC 9530). A message signature only covers header
      # fields, so the body is protected by signing this digest and then
      # checking the digest against the bytes actually received.
      module ContentDigest
        ALGORITHMS = { "sha-256" => "SHA256", "sha-512" => "SHA512" }.freeze

        module_function

        def build(body, algorithm: "sha-256")
          digest = OpenSSL::Digest.new(ALGORITHMS.fetch(algorithm)).digest(body.to_s)
          "#{algorithm}=:#{[digest].pack('m0')}:"
        end

        # True only if the field carries at least one supported algorithm and
        # every supported digest it carries matches `body`.
        def match?(field_value, body)
          return false if field_value.nil?

          checked = 0
          StructuredFields.parse_dictionary(field_value).each do |algorithm, item|
            openssl_name = ALGORITHMS[algorithm]
            next if openssl_name.nil?
            return false unless item.is_a?(StructuredFields::Item) && item.value.is_a?(StructuredFields::ByteSequence)

            expected = OpenSSL::Digest.new(openssl_name).digest(body.to_s)
            return false unless OpenSSL.secure_compare(expected, item.value.bytes)

            checked += 1
          end
          checked.positive?
        rescue StructuredFields::ParseError
          false
        end
      end
    end
  end
end
