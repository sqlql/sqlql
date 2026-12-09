# frozen_string_literal: true

require "json"
require "securerandom"
require_relative "../../core/schema"
require_relative "../../core/principal"
require_relative "../../core/engine"
require_relative "../rack/app"
require_relative "../mcp/server"

module SQLQL
  module Adapters
    module Rails
      # Imports ActiveRecord model metadata (`table_name`, `columns_hash`) into
      # SQLQL::Core::Schema with safe-by-default credential exclusions and PII labels.
      class SchemaImporter
        DEFAULT_EXCLUDED_COLUMNS = %w[
          password_digest
          encrypted_password
          password_hash
          reset_password_token
          confirmation_token
          unlock_token
          secret_key
          api_secret
          otp_secret
          remember_token
        ].freeze

        DEFAULT_PII_COLUMNS = %w[
          email
          email_address
          phone
          phone_number
          mobile
          ssn
          social_security_number
          address
          street_address
          birth_date
          date_of_birth
          dob
        ].freeze

        def self.import(
          models:,
          label_policy: nil,
          virtual_ctes: [],
          overrides: {},
          excluded_columns: DEFAULT_EXCLUDED_COLUMNS,
          pii_columns: DEFAULT_PII_COLUMNS
        )
          tables = models.map do |model|
            tname = model.table_name.to_s
            override = overrides[tname.to_sym] || overrides[tname] || {}
            extra_exclude = (override[:exclude] || []).map { |c| c.to_s.downcase }
            label_overrides = {}
            (override[:labels] || {}).each do |k, v|
              label_overrides[k.to_s.downcase] = v.to_sym
            end

            cols = []
            model.columns_hash.each do |col_name, col_meta|
              cname = col_name.to_s
              lower = cname.downcase
              next if excluded_columns.include?(lower) || extra_exclude.include?(lower)

              label = if label_overrides.key?(lower)
                label_overrides[lower]
              elsif pii_columns.include?(lower)
                :pii
              else
                :public
              end

              pg_type = if col_meta.respond_to?(:sql_type) && !col_meta.sql_type.nil?
                col_meta.sql_type.to_s
              elsif col_meta.respond_to?(:type) && !col_meta.type.nil?
                col_meta.type.to_s
              end

              cols << Core::ColumnSpec.new(name: cname, label: label, type: pg_type)
            end

            Core::TableConfig.new(
              name: tname,
              columns: cols,
              policy: override[:policy],
              raw_schema: override[:raw_schema] || "public",
              description: override[:description]
            )
          end

          Core::Schema.new(tables: tables, label_policy: label_policy, virtual_ctes: virtual_ctes)
        end
      end

      # Bridges existing Rails authentication (Warden / Devise / Rails 8 auth)
      # into a SQLQL::Core::Principal.
      class CurrentUserBridge
        def initialize(user_resolver: nil, principal_builder: nil)
          @user_resolver = user_resolver || ->(env) { env["warden"]&.user }
          @principal_builder = principal_builder || method(:default_principal)
        end

        def resolve(env)
          user = @user_resolver.call(env)
          return nil if user.nil?

          @principal_builder.call(user)
        end

        private

        def default_principal(user)
          uid = user.respond_to?(:id) ? user.id : user.to_s
          role = user.respond_to?(:role) ? user.role.to_s : "member"
          Core::Principal.new(
            actor: "user:#{uid}",
            role: role,
            context: { user_id: uid },
            auth_method: :rails
          )
        end
      end

      # Rack-compatible mountable Rails Addon endpoint (`mount mount_app => "/admin/sqlql"`).
      # Exposes:
      #   POST /               - SQLQL Query (using Rails current_user or Bearer)
      #   POST /commands/:name - SQLQL Command (RubyCommand / StoredProc)
      #   POST /mcp            - Auto-generated MCP JSON-RPC 2.0 server
      class Mount
        def initialize(
          engine:,
          current_user_bridge: nil,
          authenticator: nil,
          mcp_authenticator: nil,
          mcp_server: nil,
          allow_anonymous: false,
          allowed_origins: nil,
          max_response_bytes: nil,
          live_query_manager: nil
        )
          @engine = engine
          @current_user_bridge = current_user_bridge
          @mcp_authenticator = mcp_authenticator || authenticator
          @mcp_server = mcp_server || MCP::Server.new(engine: engine)
          @allowed_origins = allowed_origins

          combined_auth = if !authenticator.nil? || !current_user_bridge.nil?
            lambda do |token, env|
              if !token.nil? && !authenticator.nil?
                res = authenticator.respond_to?(:arity) && authenticator.arity == 1 ? authenticator.call(token) : authenticator.call(token, env)
                return res unless res.nil?
              end
              current_user_bridge&.resolve(env)
            end
          end

          @rack_app = Rack::App.new(
            engine: engine,
            path: "/",
            authenticator: combined_auth,
            allow_anonymous: allow_anonymous,
            allowed_origins: allowed_origins,
            max_response_bytes: max_response_bytes,
            live_query_manager: live_query_manager
          )
        end

        def call(env)
          path = normalize_path(env["PATH_INFO"].to_s)
          if path == "/mcp"
            return handle_mcp(env)
          end

          # If Rails session authentication (no Bearer header) is active, resolve via bridge
          if !@current_user_bridge.nil? && (env["HTTP_AUTHORIZATION"].nil? || env["HTTP_AUTHORIZATION"].strip.empty?)
            principal = @current_user_bridge.resolve(env)
            if !principal.nil?
              env_with_bridge = env.merge("HTTP_AUTHORIZATION" => "Bearer __rails_session__")
              return @rack_app.call(env_with_bridge)
            end
          end

          @rack_app.call(env)
        end

        private

        def handle_mcp(env)
          request_id = env["HTTP_X_REQUEST_ID"] || SecureRandom.uuid
          unless env["REQUEST_METHOD"].to_s.upcase == "POST"
            return json_response(405, { "error" => "method not allowed" }, request_id, { "allow" => "POST" })
          end

          principal = authenticate_mcp(env)
          if principal.nil? && !@mcp_authenticator.nil?
            return json_response(401, { "error" => "unauthorized" }, request_id)
          end

          input = env["rack.input"]
          raw_body = if input.nil?
            ""
          else
            input.rewind if input.respond_to?(:rewind)
            input.read.to_s
          end

          response_json = @mcp_server.handle_json(
            raw_body,
            context: principal ? principal.context : {},
            role: principal ? principal.role : nil,
            actor: principal ? principal.actor : nil,
            request_id: request_id
          )

          if response_json.nil?
            [202, { "x-request-id" => request_id }, []]
          else
            [200, { "content-type" => "application/json; charset=utf-8", "x-request-id" => request_id }, [response_json]]
          end
        end

        def authenticate_mcp(env)
          return nil if @mcp_authenticator.nil?

          header = env["HTTP_AUTHORIZATION"]
          match = header ? /\ABearer\s+(\S+)\z/i.match(header.strip) : nil
          return nil unless match

          token = match[1]
          res = @mcp_authenticator.call(token)
          return res if res.is_a?(Core::Principal)
          return nil unless res.is_a?(Hash)

          Core::Principal.new(
            actor: res[:actor] || res["actor"] || "agent",
            role: res[:role] || res["role"],
            context: res[:context] || res["context"] || {},
            acting_for: res[:acting_for] || res["acting_for"],
            auth_method: :bearer_token
          )
        end

        def normalize_path(path)
          stripped = path.to_s.chomp("/")
          stripped.empty? ? "/" : stripped
        end

        def json_response(status, body_hash, request_id, extra_headers = {})
          headers = {
            "content-type" => "application/json; charset=utf-8",
            "x-request-id" => request_id
          }.merge(extra_headers)
          [status, headers, [JSON.generate(body_hash)]]
        end
      end
    end
  end
end
