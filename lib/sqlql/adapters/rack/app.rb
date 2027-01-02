# frozen_string_literal: true

require "json"
require "securerandom"
require "uri"
require_relative "../../core/engine"
require_relative "../../core/live_query"
require_relative "sse"

module SQLQL
  module Adapters
    module Rack
      # Thin Rack 3 compatible HTTP adapter delegating to SQLQL::Core::Engine.
      # Endpoints:
      #   QUERY or POST <path>        - Execute a SQLQL Query
      #   POST <path>/commands/<name> - Execute a registered SQLQL Command
      #
      # HTTP Message Signatures (RFC 9421) are opt-in, see
      # docs/http-message-signatures.md:
      #   signature_verifier:     an HTTPSignature::Verifier for request signatures
      #   signature_required_for: :commands (default), :all or :none. A signature
      #                           that is presented but invalid is always rejected.
      #   response_signer:        an HTTPSignature::Signer for JSON responses
      class App
        CONTENT_TYPE_JSON = "application/json; charset=utf-8"
        CONTENT_TYPE_FORM = "application/x-www-form-urlencoded"
        QUERY_METHODS = %w[QUERY POST].freeze
        QUERY_MEDIA_TYPES = %w[application/sql application/json text/plain].freeze
        SIGNATURE_REQUIREMENTS = %i[commands all none].freeze
        # Rack env key holding the HTTPSignature::Verification of a verified
        # request, so a two-argument authenticator can bind the principal to
        # the signing key.
        SIGNATURE_ENV_KEY = "sqlql.http_signature"

        def initialize(
          engine:,
          path: "/sqlql",
          authenticator: nil,
          default_role: nil,
          allow_anonymous: false,
          allowed_origins: nil,
          max_response_bytes: nil,
          request_id_generator: nil,
          live_query_manager: nil,
          sse_max_events: nil,
          executor: nil,
          signature_verifier: nil,
          signature_required_for: :commands,
          response_signer: nil,
          token_exchanger: nil,
          token_issuer: nil
        )
          unless SIGNATURE_REQUIREMENTS.include?(signature_required_for)
            raise ArgumentError, "signature_required_for must be one of #{SIGNATURE_REQUIREMENTS.inspect}"
          end

          @engine = engine
          @path = normalize_path(path)
          @commands_prefix = @path == "/" ? "/commands/" : "#{@path}/commands/"
          @oauth_token_path = @path == "/" ? "/oauth/token" : "#{@path}/oauth/token"
          @jwks_path = @path == "/" ? "/.well-known/jwks.json" : "#{@path}/.well-known/jwks.json"
          @openid_config_path = @path == "/" ? "/.well-known/openid-configuration" : "#{@path}/.well-known/openid-configuration"
          @authenticator = authenticator
          @default_role = default_role
          @allow_anonymous = allow_anonymous
          @allowed_origins = allowed_origins
          @max_response_bytes = max_response_bytes
          @request_id_generator = request_id_generator || -> { SecureRandom.uuid }
          @live_query_manager = live_query_manager
          @sse_max_events = sse_max_events
          @executor = executor
          @token_exchanger = token_exchanger
          @token_issuer = token_issuer
          @signature_verifier = signature_verifier
          @signature_required_for = signature_required_for
          @response_signer = response_signer
        end

        def call(env)
          request_id = extract_request_id(env)
          sign_response(route(env, request_id))
        end

        private

        def route(env, request_id)
          req_path = normalize_path(env["PATH_INFO"].to_s)
          method = env["REQUEST_METHOD"].to_s.upcase

          if !origin_allowed?(env)
            return json_error(403, "origin not allowed", request_id)
          end

          if req_path == @path
            return method_not_allowed(request_id, QUERY_METHODS.join(", ")) unless QUERY_METHODS.include?(method)

            handle_query(env, request_id, method)
          elsif req_path.start_with?(@commands_prefix) && req_path.length > @commands_prefix.length
            return method_not_allowed(request_id) unless method == "POST"

            command_name = req_path.delete_prefix(@commands_prefix)
            return json_error(404, "not found", request_id) if command_name.include?("/")

            handle_command(env, command_name, request_id)
          elsif !@token_exchanger.nil? && req_path == @oauth_token_path
            return method_not_allowed(request_id, "POST") unless method == "POST"

            handle_token_exchange(env, request_id)
          elsif !@token_issuer.nil? && req_path == @jwks_path
            return method_not_allowed(request_id, "GET") unless method == "GET"

            handle_jwks(request_id)
          elsif !@token_issuer.nil? && req_path == @openid_config_path
            return method_not_allowed(request_id, "GET") unless method == "GET"

            handle_openid_configuration(request_id)
          else
            json_error(404, "not found", request_id)
          end
        end

        def handle_query(env, request_id, method)
          return signature_error(request_id) unless signature_acceptable?(env, :queries)

          auth = authenticate(env)
          return json_error(401, "unauthorized", request_id) if auth.nil?

          media_type = env["CONTENT_TYPE"].to_s.partition(";").first.strip.downcase
          if method == "QUERY" && !QUERY_MEDIA_TYPES.include?(media_type)
            return json_error(415, "unsupported or missing query content type", request_id)
          end

          parsed = parse_query_body(env, media_type)
          return json_error(400, parsed[:error], request_id) if parsed[:error]

          min_lsn = non_empty_string(env["HTTP_X_SQLQL_MIN_LSN"])
          request = Core::QueryRequest.new(
            sql: parsed[:sql],
            context: auth[:context],
            role: auth[:role],
            actor: auth[:actor],
            acting_for: auth[:acting_for],
            why: parsed[:why],
            request_id: request_id,
            min_lsn: min_lsn
          )

          if !@live_query_manager.nil? && Core::LiveQueryParser.parse(request.sql).live?
            return SSE.stream_response(
              live_query_manager: @live_query_manager,
              request: request,
              request_id: request_id,
              max_events: @sse_max_events
            )
          end

          response = if !min_lsn.nil? && !@executor.nil? && @executor.respond_to?(:with_min_lsn)
            @executor.with_min_lsn(min_lsn) { @engine.execute_query(request) }
          else
            @engine.execute_query(request)
          end
          if response.ok?
            json_ok(200, response.rows, request_id)
          else
            json_error(response.status, response.error, request_id)
          end
        end

        def handle_command(env, command_name, request_id)
          return signature_error(request_id) unless signature_acceptable?(env, :commands)

          auth = authenticate(env)
          return json_error(401, "unauthorized", request_id) if auth.nil?

          parsed = parse_command_body(env)
          return json_error(400, parsed[:error], request_id) if parsed[:error]

          request = Core::CommandRequest.new(
            name: command_name,
            args: parsed[:args],
            context: auth[:context],
            role: auth[:role],
            actor: auth[:actor],
            acting_for: auth[:acting_for],
            why: parsed[:why],
            request_id: request_id,
            confirmation_token: parsed[:confirmation_token]
          )

          response = @engine.execute_command(request)
          if response.ok?
            lsn = response.lsn || (@executor.respond_to?(:last_write_lsn) ? @executor.last_write_lsn : nil)
            extra = lsn.nil? ? {} : { "x-sqlql-lsn" => lsn }
            json_ok(200, { "result" => response.result }, request_id, extra_headers: extra)
          elsif response.confirmation_required?
            payload = {
              "confirmation_required" => true,
              "confirmation_token" => response.confirmation_token,
              "preview" => response.preview
            }
            json_ok(202, payload, request_id)
          else
            json_error(response.status, response.error, request_id)
          end
        end

        # Neither a Query nor a Command: signed only when everything must be.
        def handle_token_exchange(env, request_id)
          return signature_error(request_id) unless signature_acceptable?(env, :token_exchange)

          no_store = {
            "cache-control" => "no-store",
            "pragma" => "no-cache"
          }
          media_type = env["CONTENT_TYPE"].to_s.partition(";").first.strip.downcase
          unless media_type == CONTENT_TYPE_FORM
            return oauth_json(
              400,
              {
                "error" => "invalid_request",
                "error_description" => "content-type must be application/x-www-form-urlencoded"
              },
              request_id,
              extra_headers: no_store
            )
          end

          params = parse_form_body(read_body(env))
          if params.nil?
            return oauth_json(
              400,
              {
                "error" => "invalid_request",
                "error_description" => "malformed or duplicate form parameters"
              },
              request_id,
              extra_headers: no_store
            )
          end

          result = @token_exchanger.exchange(params, env: env)
          headers = no_store
          headers = headers.merge("www-authenticate" => "Bearer") if result.status == 401
          oauth_json(result.status, result.body, request_id, extra_headers: headers)
        end

        def handle_jwks(request_id)
          json_ok(200, @token_issuer.jwks, request_id, extra_headers: { "cache-control" => "public, max-age=300" })
        end

        def handle_openid_configuration(request_id)
          jwks_uri = resolve_metadata_url(@token_issuer.issuer, "/.well-known/jwks.json", @jwks_path)
          token_endpoint = if @token_exchanger.nil?
            nil
          else
            resolve_metadata_url(@token_issuer.issuer, "/oauth/token", @oauth_token_path)
          end
          payload = @token_issuer.openid_configuration(
            token_endpoint: token_endpoint,
            jwks_uri: jwks_uri,
            token_endpoint_auth_methods: @token_exchanger&.client_auth_methods
          )
          json_ok(200, payload, request_id, extra_headers: { "cache-control" => "public, max-age=300" })
        end

        def resolve_metadata_url(issuer_url, suffix, full_path)
          base = issuer_url.to_s.chomp("/")
          issuer_path = normalize_path(URI.parse(base).path)
          if issuer_path == @path || @path == "/"
            "#{base}#{suffix}"
          else
            "#{base}#{full_path}"
          end
        rescue URI::InvalidURIError
          "#{base}#{suffix}"
        end

        def parse_form_body(raw_body)
          pairs = URI.decode_www_form(raw_body)
          params = {}
          pairs.each do |key, value|
            return nil if params.key?(key)

            params[key] = value
          end
          params
        rescue ArgumentError
          nil
        end

        def oauth_json(status, payload, request_id, extra_headers: {})
          headers = base_headers(request_id).merge(extra_headers)
          body = JSON.generate(payload)
          [status, headers, [body]]
        end

        # Runs before authentication so the verified signature is available to
        # the authenticator. The failure reason stays server-side: the client
        # only learns that the signature was not accepted.
        def signature_acceptable?(env, kind)
          return true if @signature_verifier.nil?

          presented = !env["HTTP_SIGNATURE"].nil? || !env["HTTP_SIGNATURE_INPUT"].nil?
          required = @signature_required_for == :all || (@signature_required_for == :commands && kind == :commands)
          return true unless presented || required

          verification = @signature_verifier.verify_request(env)
          env[SIGNATURE_ENV_KEY] = verification if verification.ok?
          verification.ok?
        end

        def signature_error(request_id)
          json_error(401, "invalid or missing HTTP message signature", request_id)
        end

        # Streaming (SSE) bodies are not known up front and stay unsigned.
        def sign_response(response)
          status, headers, body = response
          return response if @response_signer.nil? || !body.is_a?(Array)

          added = @response_signer.sign_response(status: status, headers: headers, body: body.join)
          [status, headers.merge(added), body]
        end

        def authenticate(env)
          if @authenticator.nil?
            return { context: {}, role: @default_role, actor: nil, acting_for: nil }
          end

          raw_header = env["HTTP_AUTHORIZATION"]
          if (raw_header.nil? || raw_header.strip.empty?) && @allow_anonymous
            anon = Core::Principal.anonymous(role: @default_role || "anonymous")
            return principal_to_auth_hash(anon)
          end

          token = extract_bearer_token(raw_header)
          return nil if token.nil?

          arity = if @authenticator.respond_to?(:arity)
            @authenticator.arity
          else
            @authenticator.method(:call).arity
          end
          result = if arity == 1
            @authenticator.call(token)
          else
            @authenticator.call(token, env)
          end

          if result.is_a?(Core::Principal)
            return principal_to_auth_hash(result)
          end

          return nil unless result.is_a?(Hash)

          {
            context: result[:context] || result["context"] || {},
            role: result.key?(:role) ? result[:role] : result["role"],
            actor: result.key?(:actor) ? result[:actor] : result["actor"],
            acting_for: result.key?(:acting_for) ? result[:acting_for] : result["acting_for"]
          }
        end

        def principal_to_auth_hash(principal)
          {
            context: principal.context,
            role: principal.role,
            actor: principal.actor,
            acting_for: principal.acting_for
          }
        end

        def origin_allowed?(env)
          return true if @allowed_origins.nil?

          origin = env["HTTP_ORIGIN"]
          return true if origin.nil? || origin.empty?

          @allowed_origins.include?(origin)
        end

        def extract_bearer_token(header)
          return nil if header.nil?

          match = /\ABearer\s+(\S+)\z/i.match(header.strip)
          match ? match[1] : nil
        end

        def parse_query_body(env, media_type)
          raw_body = read_body(env)
          header_why = extract_why_header(env)

          if media_type == "application/json"
            payload = parse_json_object(raw_body)
            return { error: "invalid JSON body" } if payload.nil?

            sql = payload["sql"]
            return { error: "sql must be a string" } unless sql.is_a?(String)

            why = header_why || non_empty_string(payload["why"])
            { sql: sql, why: why }
          else
            { sql: raw_body, why: header_why }
          end
        end

        def parse_command_body(env)
          raw_body = read_body(env)
          header_why = extract_why_header(env)

          payload = if raw_body.strip.empty?
            {}
          else
            parse_json_object(raw_body)
          end
          return { error: "invalid JSON body" } if payload.nil?

          args = payload.key?("args") ? payload["args"] : {}
          why = header_why || non_empty_string(payload["why"])
          confirmation_token = non_empty_string(payload["confirmation_token"])

          { args: args, why: why, confirmation_token: confirmation_token }
        end

        def parse_json_object(raw_body)
          parsed = JSON.parse(raw_body)
          parsed.is_a?(Hash) ? parsed : nil
        rescue JSON::ParserError
          nil
        end

        def read_body(env)
          input = env["rack.input"]
          return "" if input.nil?

          input.rewind if input.respond_to?(:rewind)
          input.read.to_s
        end

        def extract_why_header(env)
          non_empty_string(env["HTTP_X_SQLQL_WHY"])
        end

        def extract_request_id(env)
          non_empty_string(env["HTTP_X_REQUEST_ID"]) || @request_id_generator.call
        end

        def non_empty_string(value)
          return nil unless value.is_a?(String)

          stripped = value.strip
          stripped.empty? ? nil : stripped
        end

        def normalize_path(path)
          stripped = path.to_s.chomp("/")
          stripped.empty? ? "/" : stripped
        end

        def json_ok(status, payload, request_id, extra_headers: {})
          body = JSON.generate(payload)
          if @max_response_bytes && body.bytesize > @max_response_bytes
            return json_error(
              413,
              "response size limit exceeded (max_response_bytes=#{@max_response_bytes})",
              request_id
            )
          end

          [status, base_headers(request_id).merge(extra_headers), [body]]
        end

        def json_error(status, message, request_id, extra_headers: {})
          headers = base_headers(request_id).merge(extra_headers)
          body = JSON.generate({ "error" => message })
          [status, headers, [body]]
        end

        def method_not_allowed(request_id, allow = "POST")
          json_error(405, "method not allowed", request_id, extra_headers: { "allow" => allow })
        end

        def base_headers(request_id)
          {
            "content-type" => CONTENT_TYPE_JSON,
            "x-request-id" => request_id
          }
        end
      end
    end
  end
end
