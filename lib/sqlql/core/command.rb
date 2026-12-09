# frozen_string_literal: true

module SQLQL
  module Core
    class ExecutionError < StandardError; end
    class CommandInputError < StandardError; end

    class ArgSpec
      VALID_TYPES = %i[string integer number boolean object array any].freeze

      attr_reader :name, :type, :description

      def initialize(name:, type: :string, required: true, description: nil)
        @name = name.to_s
        @type = type.to_sym
        unless VALID_TYPES.include?(@type)
          raise ArgumentError, "unsupported arg type: #{type}"
        end

        @required = required
        @description = description
      end

      def required?
        @required
      end

      def valid_value?(value)
        return !@required if value.nil?

        case @type
        when :string
          value.is_a?(String)
        when :integer
          value.is_a?(Integer)
        when :number
          value.is_a?(Integer) || value.is_a?(Float)
        when :boolean
          value == true || value == false
        when :object
          value.is_a?(Hash)
        when :array
          value.is_a?(Array)
        when :any
          true
        else
          false
        end
      end
    end

    # Rails Addon / Ruby service command backend.
    class RubyCommand
      def initialize(callable = nil, &block)
        @callable = callable || block
        raise ArgumentError, "RubyCommand requires a callable or block" if @callable.nil?
      end

      def execute_command(spec:, args:, context:, correlation_comment:, executor: nil)
        @callable.call(args, context)
      end
    end

    # Standalone PostgreSQL SECURITY DEFINER stored procedure command backend.
    class StoredProcCommand
      attr_reader :schema, :function_name, :arg_names, :context_arg_names

      def initialize(function_name:, schema: "public", executor: nil, arg_names: nil, context_arg_names: [])
        @schema = schema.to_s
        @function_name = function_name.to_s
        validate_identifier!(@schema, "schema")
        validate_identifier!(@function_name, "function_name")
        @executor = executor
        @arg_names = arg_names.nil? ? nil : arg_names.map { |a| a.to_s }
        @context_arg_names = context_arg_names.map { |a| a.to_s }
      end

      def execute_command(spec:, args:, context:, correlation_comment:, executor: nil)
        target_executor = @executor || executor
        if target_executor.nil?
          raise ExecutionError, "no command executor configured"
        end

        ordered_names = @arg_names || spec.args.map { |a| a.name }
        params = ordered_names.map { |name| args[name] }

        @context_arg_names.each do |cname|
          params << fetch_context_value(context, cname)
        end

        target_executor.execute_procedure(
          schema: @schema,
          function_name: @function_name,
          params: params,
          correlation_comment: correlation_comment
        )
      end

      private

      def fetch_context_value(context, name)
        return nil unless context.is_a?(Hash)
        return context[name] if context.key?(name)

        sym = name.to_sym
        return context[sym] if context.key?(sym)

        nil
      end

      def validate_identifier!(value, label)
        if value.empty?
          raise ArgumentError, "invalid #{label}: must not be empty"
        end

        first = value[0]
        unless alpha_or_underscore?(first)
          raise ArgumentError, "invalid #{label}: #{value}"
        end

        value.each_char do |ch|
          unless alpha_or_underscore?(ch) || (ch >= "0" && ch <= "9")
            raise ArgumentError, "invalid #{label}: #{value}"
          end
        end
      end

      def alpha_or_underscore?(ch)
        (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
      end
    end

    class CommandSpec
      attr_reader :name, :description, :args, :allowed_roles, :handler, :confirmation_ttl_seconds, :approver_roles

      def initialize(
        name:,
        handler:,
        description: "",
        args: [],
        allowed_roles: nil,
        requires_confirmation: false,
        separate_approver: false,
        approver_roles: nil,
        preview_builder: nil,
        confirmation_ttl_seconds: 300
      )
        @name = name.to_s
        @description = description.to_s
        @args = args
        @allowed_roles = allowed_roles.nil? ? nil : allowed_roles.map { |r| r.to_s }
        @requires_confirmation = requires_confirmation
        @separate_approver = separate_approver
        @approver_roles = approver_roles.nil? ? nil : approver_roles.map { |r| r.to_s }
        @preview_builder = preview_builder
        @confirmation_ttl_seconds = confirmation_ttl_seconds
        @handler = handler.is_a?(Proc) ? RubyCommand.new(handler) : handler
      end

      def requires_confirmation?
        @requires_confirmation
      end

      def separate_approver?
        @separate_approver
      end

      def role_allowed?(role)
        return true if @allowed_roles.nil?
        return false if role.nil?

        @allowed_roles.include?(role.to_s)
      end

      def normalize_args(raw_args)
        return nil unless raw_args.is_a?(Hash)

        normalized = {}
        raw_args.each do |k, v|
          normalized[k.to_s] = v
        end
        normalized
      end

      def validate_args(raw_args)
        return "args must be an object" unless raw_args.is_a?(Hash)

        normalized = normalize_args(raw_args)
        known_names = @args.map { |a| a.name }

        normalized.each_key do |key|
          unless known_names.include?(key)
            return "unknown argument: #{key}"
          end
        end

        @args.each do |arg_spec|
          if !normalized.key?(arg_spec.name) || normalized[arg_spec.name].nil?
            if arg_spec.required?
              return "missing required argument: #{arg_spec.name}"
            end
          elsif !arg_spec.valid_value?(normalized[arg_spec.name])
            return "invalid type for argument '#{arg_spec.name}': expected #{arg_spec.type}"
          end
        end

        nil
      end

      def build_preview(args, context)
        if @preview_builder
          @preview_builder.call(args, context)
        else
          {
            "command" => @name,
            "description" => @description,
            "args" => args
          }
        end
      end
    end

    class CommandRegistry
      def initialize(commands: [])
        @commands = {}
        commands.each do |spec|
          register(spec)
        end
      end

      def register(spec)
        @commands[spec.name.downcase] = spec
      end

      def fetch(name)
        return nil if name.nil?

        @commands[name.to_s.downcase]
      end

      def command?(name)
        !fetch(name).nil?
      end

      def all
        @commands.values
      end

      def visible_for_role(role)
        @commands.values.select { |spec| spec.role_allowed?(role) }
      end
    end

    class ConfirmationChallenge
      attr_reader :token, :command_name, :args, :actor, :role, :preview, :expires_at,
                  :approved_by, :approved_at

      def initialize(token:, command_name:, args:, actor:, role:, preview:, expires_at:)
        @token = token
        @command_name = command_name
        @args = args
        @actor = actor
        @role = role
        @preview = preview
        @expires_at = expires_at
        @approved_by = nil
        @approved_at = nil
      end

      def approved?
        !@approved_by.nil?
      end

      def approve!(approver:, approved_at:)
        @approved_by = approver
        @approved_at = approved_at
      end
    end

    class ConfirmationCheckResult
      attr_reader :error

      def initialize(valid:, error: nil)
        @valid = valid
        @error = error
      end

      def valid?
        @valid
      end
    end

    class ConfirmationStore
      def initialize(token_generator: nil, clock: nil)
        @token_generator = token_generator
        @clock = clock
        @challenges = {}
      end

      def fetch(token)
        @challenges[token]
      end

      def create(command_name:, args:, actor:, role:, preview:, ttl_seconds: 300)
        token = generate_token
        expires_at = current_time + ttl_seconds
        challenge = ConfirmationChallenge.new(
          token: token,
          command_name: command_name.to_s.downcase,
          args: args.is_a?(Hash) ? args.dup : args,
          actor: actor,
          role: role.nil? ? nil : role.to_s,
          preview: preview,
          expires_at: expires_at
        )
        @challenges[token] = challenge
        challenge
      end

      def approve(token:, approver:, approver_role: nil, allowed_approver_roles: nil)
        challenge = @challenges[token]
        if challenge.nil?
          return ConfirmationCheckResult.new(valid: false, error: "invalid or already used confirmation token")
        end

        if current_time > challenge.expires_at
          @challenges.delete(token)
          return ConfirmationCheckResult.new(valid: false, error: "confirmation token has expired")
        end

        if approver.nil? || approver.to_s.strip.empty?
          return ConfirmationCheckResult.new(valid: false, error: "approver is required")
        end

        if !challenge.actor.nil? && approver.to_s == challenge.actor.to_s
          return ConfirmationCheckResult.new(valid: false, error: "approver must be different from requesting actor")
        end

        if !allowed_approver_roles.nil?
          if approver_role.nil? || !allowed_approver_roles.include?(approver_role.to_s)
            return ConfirmationCheckResult.new(valid: false, error: "approver role '#{approver_role}' is not authorized to approve")
          end
        end

        challenge.approve!(approver: approver.to_s, approved_at: current_time)
        ConfirmationCheckResult.new(valid: true)
      end

      def consume(token:, command_name:, args:, actor:, role:, require_separate_approval: false)
        challenge = @challenges[token]
        if challenge.nil?
          return ConfirmationCheckResult.new(valid: false, error: "invalid or already used confirmation token")
        end

        if current_time > challenge.expires_at
          @challenges.delete(token)
          return ConfirmationCheckResult.new(valid: false, error: "confirmation token has expired")
        end

        normalized_role = role.nil? ? nil : role.to_s
        if challenge.command_name != command_name.to_s.downcase ||
           challenge.args != args ||
           challenge.actor != actor ||
           challenge.role != normalized_role
          return ConfirmationCheckResult.new(valid: false, error: "confirmation token does not match command request")
        end

        if require_separate_approval && !challenge.approved?
          return ConfirmationCheckResult.new(valid: false, error: "confirmation token requires approval by a separate approver")
        end

        @challenges.delete(token)
        ConfirmationCheckResult.new(valid: true)
      end

      private

      def generate_token
        if @token_generator
          @token_generator.call
        else
          Random.urandom(16).unpack1("H*")
        end
      end

      def current_time
        if @clock
          @clock.call
        else
          Time.now.to_i
        end
      end
    end

    class CommandRequest
      attr_reader :name, :args, :context, :role, :actor, :acting_for, :why, :request_id, :confirmation_token

      def initialize(
        name:,
        args: {},
        context: nil,
        role: nil,
        actor: nil,
        acting_for: nil,
        principal: nil,
        why: nil,
        request_id: "unknown",
        confirmation_token: nil
      )
        @name = name.to_s
        @args = args
        @context = if !context.nil?
          context
        elsif !principal.nil?
          principal.context
        else
          {}
        end
        @role = !role.nil? ? role : (principal.nil? ? nil : principal.role)
        @actor = !actor.nil? ? actor : (principal.nil? ? nil : principal.actor)
        @acting_for = !acting_for.nil? ? acting_for : (principal.nil? ? nil : principal.acting_for)
        @why = why
        @request_id = request_id
        @confirmation_token = confirmation_token
      end
    end

    class CommandResponse
      attr_reader :status, :result, :error, :confirmation_token, :preview, :audit_event, :lsn

      def initialize(
        status:,
        result: nil,
        error: nil,
        confirmation_required: false,
        confirmation_token: nil,
        preview: nil,
        audit_event: nil,
        lsn: nil
      )
        @status = status
        @result = result
        @error = error
        @confirmation_required = confirmation_required
        @confirmation_token = confirmation_token
        @preview = preview
        @audit_event = audit_event
        @lsn = lsn
      end

      def ok?
        @status == 200
      end

      def confirmation_required?
        @confirmation_required
      end
    end
  end
end
