# frozen_string_literal: true

require_relative "content_digest"
require_relative "error"
require_relative "key"
require_relative "message"
require_relative "structured_fields"
require_relative "verifier"

module SQLQL
  module Adapters
    module HTTPSignature
      # Creates HTTP Message Signatures (RFC 9421). The server uses it to
      # sign responses; `sign_request` is the matching client-side helper
      # (tests, Ruby clients calling Commands).
      #
      # Both methods return only the fields to add (`content-digest`,
      # `signature-input`, `signature`) and never mutate their arguments.
      class Signer
        def initialize(key:, label: "sqlql", tag: nil, expires_in: nil, include_alg: false,
                       nonce_generator: nil, clock: nil)
          raise Error.new(:unsupported_key, "signing requires a private key") unless key.private?

          @key = key
          @label = label
          @tag = tag
          @expires_in = expires_in
          @include_alg = include_alg
          @nonce_generator = nonce_generator
          @clock = clock || -> { Time.now.to_i }
        end

        def sign_request(method:, uri:, headers: {}, body: nil, components: nil)
          digest = ContentDigest.build(body.to_s)
          signed_headers = headers.merge("content-digest" => digest)
          if components.nil?
            components = DEFAULT_REQUEST_COMPONENTS
            components += ["authorization"] unless Fields.new(headers)["authorization"].nil?
          end

          message = RequestMessage.new(method: method, uri: uri, headers: signed_headers)
          { "content-digest" => digest }.merge(signature_fields(message, components))
        end

        def sign_response(status:, headers: {}, body: nil, components: DEFAULT_RESPONSE_COMPONENTS)
          digest = ContentDigest.build(body.to_s)
          message = ResponseMessage.new(status: status, headers: headers.merge("content-digest" => digest))
          { "content-digest" => digest }.merge(signature_fields(message, components))
        end

        private

        def signature_fields(message, components)
          inner_list = StructuredFields::InnerList.new(
            items: components.map { |name| StructuredFields::Item.new(value: name, params: []) },
            params: signature_params
          )
          signature = @key.sign(SignatureBase.build(message, inner_list))
          {
            "signature-input" => "#{@label}=#{StructuredFields.serialize_inner_list(inner_list)}",
            "signature" => "#{@label}=#{StructuredFields.serialize_bare_item(
              StructuredFields::ByteSequence.new(bytes: signature)
            )}"
          }
        end

        def signature_params
          now = @clock.call
          params = [["created", now]]
          params << ["expires", now + @expires_in] unless @expires_in.nil?
          params << ["keyid", @key.keyid]
          params << ["alg", @key.algorithm] if @include_alg
          params << ["nonce", @nonce_generator.call] unless @nonce_generator.nil?
          params << ["tag", @tag] unless @tag.nil?
          params
        end
      end
    end
  end
end
