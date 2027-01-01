# frozen_string_literal: true

require_relative "content_digest"
require_relative "error"
require_relative "key"
require_relative "message"
require_relative "structured_fields"

module SQLQL
  module Adapters
    module HTTPSignature
      DEFAULT_REQUEST_COMPONENTS = %w[@method @authority @path content-digest].freeze
      DEFAULT_RESPONSE_COMPONENTS = %w[@status content-type content-digest].freeze

      # Outcome of a verification. On failure only `reason` (and `label`, if
      # one was being examined) is meaningful. `valid_until` is the last second
      # at which the verifier would still accept this signature, which is how
      # long a replay guard has to remember it.
      Verification = Data.define(
        :ok, :reason, :label, :keyid, :algorithm, :components, :created, :expires, :nonce, :tag,
        :valid_until
      ) do
        def self.failure(reason, label: nil)
          new(
            ok: false, reason: reason, label: label, keyid: nil, algorithm: nil,
            components: [], created: nil, expires: nil, nonce: nil, tag: nil,
            valid_until: nil
          )
        end

        def ok?
          ok
        end
      end

      # Verifies HTTP Message Signatures (RFC 9421) under an application
      # policy. The RFC deliberately leaves "which components must be signed"
      # and "how fresh" to the application (Section 1.4); this class is where
      # SQLQL answers those questions:
      #
      # * `required_components` must all be covered. The request default binds
      #   the method, authority, path and (through Content-Digest) the body.
      # * With `bind_authorization`, a request that carries an Authorization
      #   field must cover it, so a captured signature cannot be replayed
      #   under a different bearer token.
      # * `created` and `keyid` are mandatory; signatures older than
      #   `max_age_seconds` or past `expires` are refused.
      # * The algorithm comes from the resolved key. An `alg` parameter may
      #   only agree with it.
      # * A covered `content-digest` is checked against the actual body.
      # * `replay_guard`, if given, is called with the successful Verification
      #   and may veto it. MemoryReplayGuard and Pg::ReplayGuard accept each
      #   `keyid` + `nonce` pair once.
      class Verifier
        def initialize(
          key_resolver:,
          required_components: nil,
          bind_authorization: true,
          max_age_seconds: 300,
          clock_skew_seconds: 30,
          required_tag: nil,
          replay_guard: nil,
          authority: nil,
          scheme: nil,
          max_signatures: 4,
          clock: nil
        )
          @key_resolver = key_resolver
          @required_components = required_components
          @bind_authorization = bind_authorization
          @max_age_seconds = max_age_seconds
          @clock_skew_seconds = clock_skew_seconds
          @required_tag = required_tag
          @replay_guard = replay_guard
          @authority = authority
          @scheme = scheme
          @max_signatures = max_signatures
          @clock = clock || -> { Time.now.to_i }
        end

        def verify_request(env)
          message = RackRequestMessage.new(env, authority: @authority, scheme: @scheme)
          required = @required_components || DEFAULT_REQUEST_COMPONENTS
          if @bind_authorization && !env["HTTP_AUTHORIZATION"].to_s.empty?
            required += ["authorization"]
          end

          verify_message(
            message,
            signature_input: env["HTTP_SIGNATURE_INPUT"],
            signature: env["HTTP_SIGNATURE"],
            required: required,
            body_reader: -> { read_rack_body(env) }
          )
        end

        # For clients checking the provenance of a SQLQL response.
        def verify_response(status:, headers:, body:)
          fields = Fields.new(headers)
          verify_message(
            ResponseMessage.new(status: status, headers: headers),
            signature_input: fields["signature-input"],
            signature: fields["signature"],
            required: @required_components || DEFAULT_RESPONSE_COMPONENTS,
            body_reader: -> { body.to_s }
          )
        end

        private

        def verify_message(message, signature_input:, signature:, required:, body_reader:)
          if signature_input.to_s.empty? || signature.to_s.empty?
            return Verification.failure(:missing_signature)
          end

          inputs = StructuredFields.parse_dictionary(signature_input)
          signatures = StructuredFields.parse_dictionary(signature)
          return Verification.failure(:too_many_signatures) if inputs.length > @max_signatures

          # A message may carry signatures meant for other parties (a proxy,
          # another audience). Accept the first one that satisfies the whole
          # policy; report the last failure otherwise.
          result = Verification.failure(:missing_signature)
          inputs.each do |label, inner_list|
            result = verify_label(message, label, inner_list, signatures[label], required, body_reader)
            return result if result.ok?
          end
          result
        rescue StructuredFields::ParseError
          Verification.failure(:malformed)
        end

        def verify_label(message, label, inner_list, signature_item, required, body_reader)
          check_label(message, label, inner_list, signature_item, required, body_reader)
        rescue Error => e
          Verification.failure(e.reason, label: label)
        end

        def check_label(message, label, inner_list, signature_item, required, body_reader)
          unless inner_list.is_a?(StructuredFields::InnerList) &&
                 signature_item.is_a?(StructuredFields::Item) &&
                 signature_item.value.is_a?(StructuredFields::ByteSequence)
            raise Error, :malformed
          end

          params = inner_list.params.to_h
          created = params["created"]
          keyid = params["keyid"]
          raise Error, :missing_parameter unless created.is_a?(Integer) && keyid.is_a?(String) && !keyid.empty?

          components = inner_list.items.map(&:value)
          raise Error, :unsupported_component unless inner_list.items.all? { |item| item.params.empty? }
          raise Error, :insufficient_coverage unless (required - components).empty?

          check_freshness(created, params["expires"])
          raise Error, :tag_mismatch if !@required_tag.nil? && params["tag"] != @required_tag

          key = @key_resolver.call(keyid)
          raise Error, :unknown_key unless key.is_a?(Key)
          raise Error, :algorithm_mismatch if params.key?("alg") && params["alg"] != key.algorithm

          base = SignatureBase.build(message, inner_list)
          raise Error, :signature_mismatch unless key.verify(signature_item.value.bytes, base)

          if components.include?("content-digest") &&
             !ContentDigest.match?(message.component("content-digest"), body_reader.call)
            raise Error, :content_digest_mismatch
          end

          verification = Verification.new(
            ok: true, reason: nil, label: label, keyid: keyid, algorithm: key.algorithm,
            components: components, created: created, expires: params["expires"],
            nonce: params["nonce"], tag: params["tag"],
            valid_until: valid_until(created, params["expires"])
          )
          raise Error, :replayed if !@replay_guard.nil? && !@replay_guard.call(verification)

          verification
        end

        def check_freshness(created, expires)
          now = @clock.call
          raise Error, :not_yet_valid if created > now + @clock_skew_seconds
          raise Error, :stale if now > created + @max_age_seconds + @clock_skew_seconds

          return if expires.nil?
          raise Error, :missing_parameter unless expires.is_a?(Integer)
          raise Error, :expired if now > expires + @clock_skew_seconds
        end

        # Mirrors the upper bounds enforced by check_freshness.
        def valid_until(created, expires)
          [created + @max_age_seconds, expires].compact.min + @clock_skew_seconds
        end

        def read_rack_body(env)
          input = env["rack.input"]
          return "" if input.nil?

          input.rewind if input.respond_to?(:rewind)
          body = input.read.to_s
          input.rewind if input.respond_to?(:rewind)
          body
        end
      end
    end
  end
end
