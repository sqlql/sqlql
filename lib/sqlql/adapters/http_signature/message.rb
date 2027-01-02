# frozen_string_literal: true

require "uri"
require_relative "error"
require_relative "structured_fields"

module SQLQL
  module Adapters
    module HTTPSignature
      DEFAULT_PORTS = { "http" => 80, "https" => 443 }.freeze

      # Shared derivation of RFC 9421 Section 2.2 request components from a
      # scheme / authority / path / query tuple. Includers provide those four
      # plus `http_method` and `field(name)`.
      module RequestComponents
        def component(name)
          case name
          when "@method" then http_method
          when "@authority" then authority
          when "@scheme" then scheme
          when "@path" then path
          when "@query" then "?#{query}"
          when "@request-target" then query.empty? ? path : "#{path}?#{query}"
          when "@target-uri" then "#{scheme}://#{authority}#{component('@request-target')}"
          else
            name.start_with?("@") ? nil : field(name)
          end
        end

        private

        def normalize_authority(raw, scheme)
          host, _, port = raw.to_s.strip.downcase.rpartition(":")
          return raw.to_s.strip.downcase if host.empty? || port !~ /\A\d+\z/

          port.to_i == DEFAULT_PORTS[scheme] ? host : "#{host}:#{port}"
        end
      end

      # Server-side view of a request, read from a Rack env.
      #
      # Behind a TLS-terminating proxy the env describes the internal hop, not
      # what the client signed (RFC 9421 Appendix B.3), so `authority:` and
      # `scheme:` let the operator pin the public values instead of trusting
      # forwarded headers.
      class RackRequestMessage
        include RequestComponents

        UNPREFIXED_FIELDS = { "content-type" => "CONTENT_TYPE", "content-length" => "CONTENT_LENGTH" }.freeze

        def initialize(env, authority: nil, scheme: nil)
          @env = env
          @scheme_override = scheme
          @authority_override = authority
        end

        private

        def http_method
          @env["REQUEST_METHOD"].to_s
        end

        def scheme
          (@scheme_override || @env["rack.url_scheme"]).to_s.downcase
        end

        def authority
          raw = @authority_override || @env["HTTP_HOST"]
          if raw.nil? || raw.empty?
            raw = [@env["SERVER_NAME"], @env["SERVER_PORT"]].compact.join(":")
          end
          normalize_authority(raw, scheme)
        end

        def path
          full = "#{@env['SCRIPT_NAME']}#{@env['PATH_INFO']}"
          full.empty? ? "/" : full
        end

        def query
          @env["QUERY_STRING"].to_s
        end

        # Rack folds repeated fields into one comma-joined value, which is
        # exactly the combined field value RFC 9421 Section 2.1 signs. Rack
        # cannot tell `x_foo` from `x-foo`, so underscored names are refused.
        def field(name)
          return nil if name.include?("_")

          key = UNPREFIXED_FIELDS[name] || "HTTP_#{name.upcase.tr('-', '_')}"
          value = @env[key]
          value.nil? ? nil : value.to_s.strip
        end
      end

      # Client-side view of a request about to be sent.
      class RequestMessage
        include RequestComponents

        def initialize(method:, uri:, headers: {})
          @http_method = method.to_s.upcase
          @uri = uri.is_a?(URI::Generic) ? uri : URI.parse(uri.to_s)
          @fields = Fields.new(headers)
        end

        private

        attr_reader :http_method

        def scheme
          @uri.scheme.to_s.downcase
        end

        def authority
          normalize_authority(@uri.port.nil? ? @uri.host : "#{@uri.host}:#{@uri.port}", scheme)
        end

        def path
          @uri.path.to_s.empty? ? "/" : @uri.path
        end

        def query
          @uri.query.to_s
        end

        def field(name)
          @fields[name]
        end
      end

      class ResponseMessage
        def initialize(status:, headers: {})
          @status = status
          @fields = Fields.new(headers)
        end

        def component(name)
          return @status.to_i.to_s if name == "@status"

          name.start_with?("@") ? nil : @fields[name]
        end
      end

      # Case-insensitive header lookup producing the combined field value.
      class Fields
        def initialize(headers)
          @values = {}
          headers.each do |name, value|
            key = name.to_s.downcase
            parts = Array(value).map { |part| part.to_s.strip }
            @values[key] = ((@values[key] || []) + parts)
          end
        end

        def [](name)
          parts = @values[name]
          parts.nil? ? nil : parts.join(", ")
        end
      end

      # Builds the signature base of RFC 9421 Section 2.5.
      #
      # Component parameters (`sf`, `key`, `bs`, `tr`, `req`) and
      # `@query-param` are not implemented, so they fail closed instead of
      # being signed or verified with the wrong canonicalization.
      module SignatureBase
        COMPONENT_NAME = /\A@?[a-z0-9!#$%&'*+\-.^_`|~]+\z/

        module_function

        def build(message, inner_list)
          seen = {}
          lines = inner_list.items.map do |item|
            name = item.value
            unless name.is_a?(String) && COMPONENT_NAME.match?(name) && name != "@signature-params"
              raise Error.new(:unsupported_component, "invalid component identifier")
            end
            raise Error.new(:unsupported_component, "component parameters are not supported") unless item.params.empty?
            raise Error.new(:malformed, "duplicate component #{name}") if seen.key?(name)

            seen[name] = true
            value = message.component(name)
            raise Error.new(:missing_component, "message has no #{name} component") if value.nil?
            raise Error.new(:malformed, "component value is not a single ASCII line") unless single_ascii_line?(value)

            "#{StructuredFields.serialize_bare_item(name)}: #{value}"
          end
          lines << %("@signature-params": #{StructuredFields.serialize_inner_list(inner_list)})
          lines.join("\n")
        end

        def single_ascii_line?(value)
          value.ascii_only? && !value.match?(/[\r\n]/)
        end
      end
    end
  end
end
