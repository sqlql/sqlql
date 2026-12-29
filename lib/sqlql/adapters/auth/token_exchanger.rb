# frozen_string_literal: true

require_relative "../../core/principal"
require_relative "token_issuer"

module SQLQL
  module Adapters
    module Auth
      # Outcome of an RFC 8693 token exchange request.
      class ExchangeResult
        attr_reader :status, :body, :error, :error_description, :issued_token,
                    :principal, :actor_principal

        def initialize(
          status:,
          body:,
          error: nil,
          error_description: nil,
          issued_token: nil,
          principal: nil,
          actor_principal: nil
        )
          @status = status
          @body = body
          @error = error
          @error_description = error_description
          @issued_token = issued_token
          @principal = principal
          @actor_principal = actor_principal
        end

        def ok?
          @status == 200
        end
      end

      # RFC 8693 OAuth 2.0 Token Exchange handler.
      #
      # Exchanges a verified external IdP OIDC token (or an existing SQLQL token)
      # into a short-lived SQLQL-scoped JWT access token, with optional on-behalf-of
      # service delegation (`actor_token` -> RFC 8693 `act` claim -> SQLQL `acting_for`),
      # target audience validation, and scope / role attenuation.
      class TokenExchanger
        GRANT_TYPE = TokenIssuer::GRANT_TYPE_TOKEN_EXCHANGE
        TOKEN_TYPE_ACCESS = TokenIssuer::TOKEN_TYPE_ACCESS
        TOKEN_TYPE_ID = "urn:ietf:params:oauth:token-type:id_token"
        TOKEN_TYPE_JWT = TokenIssuer::TOKEN_TYPE_JWT

        SUPPORTED_SUBJECT_TOKEN_TYPES = [
          TOKEN_TYPE_ACCESS,
          TOKEN_TYPE_ID,
          TOKEN_TYPE_JWT
        ].freeze

        SUPPORTED_REQUESTED_TOKEN_TYPES = [
          TOKEN_TYPE_ACCESS,
          TOKEN_TYPE_JWT
        ].freeze

        attr_reader :token_issuer

        def initialize(
          subject_verifier:,
          token_issuer:,
          actor_verifier: nil,
          client_authenticator: nil,
          allowed_audiences: nil,
          allowed_scopes: nil,
          allow_delegation: false,
          allowed_actor_roles: nil,
          delegation_policy: nil,
          role_attenuator: nil,
          max_delegation_depth: 3,
          ttl_seconds: nil,
          audit_hook: nil
        )
          @subject_verifier = subject_verifier
          @token_issuer = token_issuer
          @actor_verifier = actor_verifier
          @client_authenticator = client_authenticator
          @allowed_audiences = allowed_audiences.nil? ? nil : Array(allowed_audiences).map(&:to_s)
          @allowed_scopes = allowed_scopes.nil? ? nil : Array(allowed_scopes).map(&:to_s)
          @allow_delegation = allow_delegation
          @allowed_actor_roles = allowed_actor_roles.nil? ? nil : Array(allowed_actor_roles).map(&:to_s)
          @delegation_policy = delegation_policy
          @role_attenuator = role_attenuator
          @max_delegation_depth = max_delegation_depth
          @ttl_seconds = ttl_seconds
          @audit_hook = audit_hook
        end

        def exchange(params, env: nil)
          unless params.is_a?(Hash)
            return fail_exchange(400, "invalid_request", "request parameters must be a key-value map")
          end

          if !@client_authenticator.nil?
            client_ok = authenticate_client(params, env)
            unless client_ok
              return fail_exchange(401, "unauthorized_client", "client authentication failed")
            end
          end

          grant_type = non_empty(params["grant_type"])
          unless grant_type == GRANT_TYPE
            return fail_exchange(400, "unsupported_grant_type", "only RFC 8693 token-exchange grant_type is supported")
          end

          subject_token = non_empty(params["subject_token"])
          subject_token_type = non_empty(params["subject_token_type"])
          if subject_token.nil? || subject_token_type.nil?
            return fail_exchange(400, "invalid_request", "subject_token and subject_token_type are required")
          end
          unless SUPPORTED_SUBJECT_TOKEN_TYPES.include?(subject_token_type)
            return fail_exchange(400, "invalid_request", "unsupported subject_token_type")
          end

          requested_token_type = non_empty(params["requested_token_type"]) || TOKEN_TYPE_ACCESS
          unless SUPPORTED_REQUESTED_TOKEN_TYPES.include?(requested_token_type)
            return fail_exchange(400, "invalid_request", "unsupported requested_token_type")
          end

          actor_token = non_empty(params["actor_token"])
          actor_token_type = non_empty(params["actor_token_type"])
          if actor_token.nil? != actor_token_type.nil?
            return fail_exchange(400, "invalid_request", "actor_token and actor_token_type must be provided together")
          end
          if !actor_token_type.nil? && !SUPPORTED_SUBJECT_TOKEN_TYPES.include?(actor_token_type)
            return fail_exchange(400, "invalid_request", "unsupported actor_token_type")
          end

          target_audience = resolve_target_audience(params)
          if target_audience == :invalid
            return fail_exchange(400, "invalid_target", "requested audience or resource is not allowed")
          end

          requested_scope = normalize_scope(params["scope"])
          if !requested_scope.nil? && !scopes_allowed?(requested_scope)
            return fail_exchange(400, "invalid_scope", "requested scope is not allowed")
          end

          subject_principal, existing_act = verify_subject(subject_token, env)
          if subject_principal.nil?
            return fail_exchange(400, "invalid_grant", "subject_token is invalid or expired")
          end

          actor_principal = nil
          effective_principal = subject_principal
          act_claim = existing_act

          if !actor_token.nil?
            if !@allow_delegation && @delegation_policy.nil?
              return fail_exchange(403, "access_denied", "delegated token exchange is not enabled",
                                   subject: subject_principal.actor)
            end

            actor_principal = verify_actor(actor_token, env)
            if actor_principal.nil?
              return fail_exchange(400, "invalid_grant", "actor_token is invalid or expired",
                                   subject: subject_principal.actor)
            end

            if delegation_depth(existing_act) >= @max_delegation_depth
              return fail_exchange(403, "access_denied", "maximum delegation depth exceeded",
                                   subject: subject_principal.actor, actor: actor_principal.actor)
            end

            if !@allowed_actor_roles.nil? && !@allowed_actor_roles.include?(actor_principal.role.to_s)
              return fail_exchange(403, "access_denied", "actor is not authorized to perform delegated exchange",
                                   subject: subject_principal.actor, actor: actor_principal.actor)
            end

            effective_principal = resolve_delegated_principal(
              subject_principal: subject_principal,
              actor_principal: actor_principal,
              requested_scope: requested_scope,
              requested_audience: target_audience
            )
            if effective_principal.nil?
              return fail_exchange(403, "access_denied", "delegation policy denied exchange",
                                   subject: subject_principal.actor, actor: actor_principal.actor)
            end

            act_claim = build_act_claim(actor_principal.actor, existing_act)
          end

          if !@role_attenuator.nil?
            effective_principal = @role_attenuator.call(
              principal: effective_principal,
              requested_scope: requested_scope,
              requested_audience: target_audience
            )
            if effective_principal.nil?
              return fail_exchange(403, "access_denied", "requested scope or role attenuation denied",
                                   subject: subject_principal.actor, actor: actor_principal&.actor)
            end
          end

          issued = @token_issuer.issue(
            principal: effective_principal,
            audience: target_audience,
            scope: requested_scope,
            ttl_seconds: @ttl_seconds,
            act: act_claim,
            issued_token_type: requested_token_type
          )

          record_audit(
            outcome: :ok,
            subject: subject_principal.acting_for || subject_principal.actor,
            actor: effective_principal.actor,
            acting_for: effective_principal.acting_for,
            role: effective_principal.role,
            audience: target_audience || @token_issuer.audience,
            scope: requested_scope,
            jti: issued.jti,
            expires_at: issued.expires_at
          )

          ExchangeResult.new(
            status: 200,
            body: issued.to_h,
            issued_token: issued,
            principal: effective_principal,
            actor_principal: actor_principal
          )
        end

        private

        def authenticate_client(params, env)
          arity = @client_authenticator.respond_to?(:arity) ? @client_authenticator.arity : @client_authenticator.method(:call).arity
          if arity == 1
            !!@client_authenticator.call(env)
          else
            !!@client_authenticator.call(params, env)
          end
        end

        def verify_subject(token, env)
          existing_act = nil
          if @token_issuer.respond_to?(:verify_payload)
            payload = @token_issuer.verify_payload(token)
            if !payload.nil?
              existing_act = payload["act"] if payload["act"].is_a?(Hash)
            end
          end

          principal = invoke_verifier(@subject_verifier, token, env)
          return [nil, nil] if principal.nil?

          if existing_act.nil? && !principal.acting_for.nil? && !principal.acting_for.empty?
            existing_act = { "sub" => principal.actor }
          end

          [principal, existing_act]
        end

        def verify_actor(token, env)
          verifier = @actor_verifier || @subject_verifier
          invoke_verifier(verifier, token, env)
        end

        def invoke_verifier(verifier, token, env)
          arity = verifier.respond_to?(:arity) ? verifier.arity : verifier.method(:call).arity
          res = arity == 1 ? verifier.call(token) : verifier.call(token, env)
          res.is_a?(Core::Principal) ? res : nil
        end

        def resolve_delegated_principal(subject_principal:, actor_principal:, requested_scope:, requested_audience:)
          if !@delegation_policy.nil?
            res = @delegation_policy.call(
              subject_principal: subject_principal,
              actor_principal: actor_principal,
              requested_scope: requested_scope,
              requested_audience: requested_audience
            )
            return res.is_a?(Core::Principal) ? res : nil
          end

          root_subject = subject_principal.acting_for || subject_principal.actor
          Core::Principal.new(
            actor: actor_principal.actor,
            role: subject_principal.role,
            context: subject_principal.context,
            acting_for: root_subject,
            auth_method: :oidc_exchange
          )
        end

        def build_act_claim(actor_sub, existing_act)
          claim = { "sub" => actor_sub.to_s }
          claim["act"] = existing_act unless existing_act.nil?
          claim
        end

        def delegation_depth(act)
          depth = 0
          cursor = act
          while cursor.is_a?(Hash)
            depth += 1
            cursor = cursor["act"]
          end
          depth
        end

        def resolve_target_audience(params)
          audience = non_empty(params["audience"])
          resource = non_empty(params["resource"])

          if !audience.nil? && !resource.nil? && audience != resource
            return :invalid if !@allowed_audiences.nil? &&
                               (!@allowed_audiences.include?(audience) || !@allowed_audiences.include?(resource))
          end

          target = audience || resource
          return nil if target.nil?
          return :invalid if !@allowed_audiences.nil? && !@allowed_audiences.include?(target)

          target
        end

        def normalize_scope(raw_scope)
          str = non_empty(raw_scope)
          return nil if str.nil?

          tokens = str.split(/\s+/).reject(&:empty?).uniq
          tokens.empty? ? nil : tokens.join(" ")
        end

        def scopes_allowed?(scope_str)
          return true if @allowed_scopes.nil?

          scope_str.split(" ").all? { |s| @allowed_scopes.include?(s) }
        end

        def non_empty(value)
          return nil unless value.is_a?(String)

          stripped = value.strip
          stripped.empty? ? nil : stripped
        end

        def fail_exchange(status, error, description, subject: nil, actor: nil)
          record_audit(
            outcome: :denied,
            error: error,
            error_description: description,
            subject: subject,
            actor: actor
          )

          ExchangeResult.new(
            status: status,
            body: {
              "error" => error,
              "error_description" => description
            },
            error: error,
            error_description: description
          )
        end

        def record_audit(event)
          return if @audit_hook.nil?

          @audit_hook.call(event)
        end
      end
    end
  end
end
