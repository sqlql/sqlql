# frozen_string_literal: true

require "json"
require "net/http"
require "uri"
require_relative "token_exchanger"

module SQLQL
  module Adapters
    module Auth
      # Pure-Ruby RFC 8693 OAuth 2.0 Token Exchange client for service-to-service
      # calls into SQLQL. Caches exchanged short-lived tokens with pre-expiry
      # refresh (mirroring Adapters::Pg::IamTokenProvider).
      class TokenExchangeClient
        class ExchangeError < StandardError
          attr_reader :status, :oauth_error, :error_description

          def initialize(message, status: nil, oauth_error: nil, error_description: nil)
            super(message)
            @status = status
            @oauth_error = oauth_error
            @error_description = error_description
          end
        end

        def initialize(
          token_endpoint:,
          subject_token_provider: nil,
          subject_token_type: TokenExchanger::TOKEN_TYPE_ID,
          actor_token_provider: nil,
          actor_token_type: TokenExchanger::TOKEN_TYPE_ACCESS,
          audience: nil,
          scope: nil,
          requested_token_type: TokenExchanger::TOKEN_TYPE_ACCESS,
          headers: nil,
          refresh_margin_seconds: 30,
          allow_insecure_http: false,
          http_poster: nil,
          open_timeout: 5,
          read_timeout: 5,
          clock: nil
        )
          @token_endpoint = token_endpoint.to_s
          validate_endpoint!(@token_endpoint, allow_insecure_http: allow_insecure_http)

          @subject_token_provider = subject_token_provider
          @subject_token_type = subject_token_type
          @actor_token_provider = actor_token_provider
          @actor_token_type = actor_token_type
          @audience = audience
          @scope = scope
          @requested_token_type = requested_token_type
          @headers = headers || {}
          @refresh_margin_seconds = refresh_margin_seconds
          @http_poster = http_poster
          @open_timeout = open_timeout
          @read_timeout = read_timeout
          @clock = clock || -> { Time.now.to_i }

          @cached_token = nil
          @expires_at = 0
          @mutex = Mutex.new
        end

        # Returns a cached exchanged access token, refreshing before expiry.
        def token
          @mutex.synchronize do
            now = @clock.call
            if @cached_token.nil? || now >= (@expires_at - @refresh_margin_seconds)
              raise ArgumentError, "subject_token_provider is required for cached #token" if @subject_token_provider.nil?

              subject_token = @subject_token_provider.call
              actor_token = @actor_token_provider.nil? ? nil : @actor_token_provider.call
              res = exchange_once(subject_token: subject_token, actor_token: actor_token)
              @cached_token = res["access_token"]
              expires_in = res["expires_in"].is_a?(Numeric) ? res["expires_in"].to_i : 300
              @expires_at = now + expires_in
            end
            @cached_token
          end
        end

        def call
          token
        end

        def invalidate!
          @mutex.synchronize do
            @cached_token = nil
            @expires_at = 0
          end
        end

        # Performs a single uncached RFC 8693 exchange (suitable for per-request
        # on-behalf-of delegation where each caller has a distinct subject_token).
        def exchange_once(
          subject_token:,
          subject_token_type: @subject_token_type,
          actor_token: nil,
          actor_token_type: @actor_token_type,
          audience: @audience,
          scope: @scope,
          requested_token_type: @requested_token_type
        )
          form = {
            "grant_type" => TokenExchanger::GRANT_TYPE,
            "subject_token" => subject_token.to_s,
            "subject_token_type" => subject_token_type.to_s
          }
          form["requested_token_type"] = requested_token_type.to_s unless requested_token_type.nil?
          form["audience"] = audience.to_s unless audience.nil? || audience.to_s.empty?
          form["scope"] = scope.to_s unless scope.nil? || scope.to_s.empty?
          if !actor_token.nil? && !actor_token.to_s.empty?
            form["actor_token"] = actor_token.to_s
            form["actor_token_type"] = actor_token_type.to_s
          end

          status, raw_body = post_form(form)
          parsed = parse_json(raw_body)

          if status == 200 && parsed.is_a?(Hash) && parsed["access_token"].is_a?(String) && !parsed["access_token"].empty?
            return parsed
          end

          oauth_err = parsed.is_a?(Hash) ? parsed["error"] : nil
          oauth_desc = parsed.is_a?(Hash) ? parsed["error_description"] : nil
          msg = oauth_err ? "token exchange failed (#{status}): #{oauth_err}#{oauth_desc ? " - #{oauth_desc}" : ""}" : "token exchange failed (HTTP #{status})"
          raise ExchangeError.new(msg, status: status, oauth_error: oauth_err, error_description: oauth_desc)
        end

        private

        def validate_endpoint!(url, allow_insecure_http:)
          uri = URI.parse(url)
          unless uri.is_a?(URI::HTTP) && !uri.host.nil? && !uri.host.empty?
            raise ArgumentError, "invalid token_endpoint URI"
          end
          unless uri.scheme == "https" || (allow_insecure_http && uri.scheme == "http")
            raise ArgumentError, "token_endpoint must use https unless allow_insecure_http: true"
          end
        rescue URI::InvalidURIError
          raise ArgumentError, "invalid token_endpoint URI"
        end

        def post_form(form)
          encoded = URI.encode_www_form(form)
          req_headers = {
            "Content-Type" => "application/x-www-form-urlencoded",
            "Accept" => "application/json"
          }.merge(@headers)

          if !@http_poster.nil?
            return @http_poster.call(@token_endpoint, encoded, req_headers)
          end

          uri = URI.parse(@token_endpoint)
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = (uri.scheme == "https")
          http.open_timeout = @open_timeout
          http.read_timeout = @read_timeout

          req = Net::HTTP::Post.new(uri.request_uri)
          req_headers.each { |k, v| req[k] = v }
          req.body = encoded
          res = http.request(req)
          [res.code.to_i, res.body.to_s]
        end

        def parse_json(raw_body)
          JSON.parse(raw_body.to_s)
        rescue JSON::ParserError
          nil
        end
      end
    end
  end
end
