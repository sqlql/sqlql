# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class CoreCommandTest < Test::Unit::TestCase
  class RecordingProcedureExecutor
    attr_reader :calls

    def initialize(result: { "ok" => true }, error: nil)
      @result = result
      @error = error
      @calls = []
    end

    def execute(_sql)
      []
    end

    def execute_procedure(schema:, function_name:, params:, correlation_comment: nil)
      @calls << {
        schema: schema,
        function_name: function_name,
        params: params,
        correlation_comment: correlation_comment
      }
      raise @error if @error

      @result
    end
  end

  class MemoryAuditLogger
    attr_reader :events

    def initialize
      @events = []
    end

    def record(event)
      @events << event
    end
  end

  def setup
    @parser = SQLQL::Adapters::PgQuery::Parser.new
    @schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(name: :orders, columns: %w[id status])
      ]
    )
    @executor = RecordingProcedureExecutor.new
    @audit_logger = MemoryAuditLogger.new
  end

  def test_ruby_command_execution_with_require_why_and_audit
    executed = []
    cancel_spec = SQLQL::Core::CommandSpec.new(
      name: :cancel_order,
      description: "Cancel a pending order",
      args: [
        SQLQL::Core::ArgSpec.new(name: :order_id, type: :integer, required: true),
        SQLQL::Core::ArgSpec.new(name: :reason, type: :string, required: false)
      ],
      allowed_roles: %w[support admin],
      handler: SQLQL::Core::RubyCommand.new do |args, ctx|
        executed << { args: args, ctx: ctx }
        { "cancelled_order_id" => args["order_id"], "by" => ctx[:user_id] }
      end
    )

    registry = SQLQL::Core::CommandRegistry.new
    registry.register(cancel_spec)

    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      command_registry: registry,
      require_why: true,
      audit_logger: @audit_logger
    )

    missing_why = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "cancel_order",
        args: { "order_id" => 101 },
        context: { user_id: 7 },
        role: "support",
        actor: "agent:cs-bot"
      )
    )
    assert_equal(400, missing_why.status)
    assert_equal("why is required", missing_why.error)
    assert_empty(executed)

    ok = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "cancel_order",
        args: { "order_id" => 101, "reason" => "customer requested" },
        context: { user_id: 7 },
        role: "support",
        actor: "agent:cs-bot",
        why: "Ticket #505 customer cancellation",
        request_id: "req-cmd-1"
      )
    )
    assert_true(ok.ok?)
    assert_equal(200, ok.status)
    assert_equal({ "cancelled_order_id" => 101, "by" => 7 }, ok.result)
    assert_equal(1, executed.length)
    assert_equal(1, @audit_logger.events.length)
    event = @audit_logger.events.first
    assert_equal(:command, event.kind)
    assert_equal("cancel_order", event.statement)
    assert_equal("agent:cs-bot", event.actor)
    assert_equal("Ticket #505 customer cancellation", event.why)
    assert_equal("req-cmd-1", event.request_id)
  end

  def test_stored_proc_command_delegates_to_write_executor_with_correlation_comment
    write_executor = RecordingProcedureExecutor.new(result: [{ "id" => 42, "status" => "suspended" }])
    spec = SQLQL::Core::CommandSpec.new(
      name: :suspend_user,
      description: "Suspend user via stored proc",
      args: [
        SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer),
        SQLQL::Core::ArgSpec.new(name: :note, type: :string, required: false)
      ],
      handler: SQLQL::Core::StoredProcCommand.new(
        schema: "app",
        function_name: "cmd_suspend_user"
      )
    )

    registry = SQLQL::Core::CommandRegistry.new(commands: [spec])
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      command_executor: write_executor,
      command_registry: registry
    )

    res = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "suspend_user",
        args: { "user_id" => 42, "note" => "abuse" },
        request_id: "req-99*/INJECT"
      )
    )
    assert_true(res.ok?)
    assert_equal([{ "id" => 42, "status" => "suspended" }], res.result)
    assert_empty(@executor.calls)
    assert_equal(1, write_executor.calls.length)
    call = write_executor.calls.first
    assert_equal("app", call[:schema])
    assert_equal("cmd_suspend_user", call[:function_name])
    assert_equal([42, "abuse"], call[:params])
    assert_equal("/* sqlql_req=req-99INJECT */", call[:correlation_comment])
  end

  def test_two_step_confirmation_for_destructive_commands
    now = 1_700_000_000
    store = SQLQL::Core::ConfirmationStore.new(clock: -> { now })
    deleted = []
    spec = SQLQL::Core::CommandSpec.new(
      name: :delete_account,
      description: "Permanently delete a user account",
      args: [
        SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer)
      ],
      requires_confirmation: true,
      preview_builder: ->(args, _ctx) { { "action" => "delete_account", "target_user_id" => args["user_id"] } },
      handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
        deleted << args["user_id"]
        { "deleted" => true, "user_id" => args["user_id"] }
      end
    )

    registry = SQLQL::Core::CommandRegistry.new(commands: [spec])
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      command_registry: registry,
      confirmation_store: store,
      audit_logger: @audit_logger
    )

    step1 = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 9 },
        role: "admin",
        actor: "human:alice",
        why: "GDPR deletion request"
      )
    )
    assert_equal(202, step1.status)
    assert_true(step1.confirmation_required?)
    assert_false(step1.ok?)
    assert_not_nil(step1.confirmation_token)
    assert_equal({ "action" => "delete_account", "target_user_id" => 9 }, step1.preview)
    assert_empty(deleted)
    assert_empty(@audit_logger.events)

    # Mismatched args cannot reuse the token
    tampered = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 10 },
        role: "admin",
        actor: "human:alice",
        why: "GDPR deletion request",
        confirmation_token: step1.confirmation_token
      )
    )
    assert_equal(400, tampered.status)
    assert_empty(deleted)

    # Mismatched actor cannot reuse the token
    wrong_actor = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 9 },
        role: "admin",
        actor: "human:bob",
        why: "GDPR deletion request",
        confirmation_token: step1.confirmation_token
      )
    )
    assert_equal(400, wrong_actor.status)
    assert_empty(deleted)

    # Valid confirmation executes command
    step2 = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 9 },
        role: "admin",
        actor: "human:alice",
        why: "GDPR deletion request",
        confirmation_token: step1.confirmation_token
      )
    )
    assert_equal(200, step2.status)
    assert_true(step2.ok?)
    assert_equal([9], deleted)
    assert_equal(1, @audit_logger.events.length)

    # Replaying the same token fails (single-use)
    replay = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 9 },
        role: "admin",
        actor: "human:alice",
        why: "GDPR deletion request",
        confirmation_token: step1.confirmation_token
      )
    )
    assert_equal(400, replay.status)
    assert_equal([9], deleted)

    # Expired token fails
    step3 = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 11 },
        role: "admin",
        actor: "human:alice",
        why: "GDPR deletion request"
      )
    )
    now += 600
    expired = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "delete_account",
        args: { "user_id" => 11 },
        role: "admin",
        actor: "human:alice",
        why: "GDPR deletion request",
        confirmation_token: step3.confirmation_token
      )
    )
    assert_equal(400, expired.status)
    assert_match(/expired/, expired.error)
  end

  def test_command_authorization_validation_and_error_sanitization
    admin_only = SQLQL::Core::CommandSpec.new(
      name: :refund_payment,
      args: [
        SQLQL::Core::ArgSpec.new(name: :amount, type: :integer, required: true)
      ],
      allowed_roles: %w[admin],
      handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
        raise SQLQL::Core::CommandInputError, "amount must be positive" if args["amount"] <= 0
        raise SQLQL::Core::ExecutionError, "PG internal detail: secret_table violated" if args["amount"] == 999

        { "refunded" => args["amount"] }
      end
    )
    registry = SQLQL::Core::CommandRegistry.new(commands: [admin_only])
    engine = SQLQL::Core::Engine.new(
      schema: @schema,
      parser: @parser,
      executor: @executor,
      command_registry: registry
    )

    unknown = engine.execute_command(SQLQL::Core::CommandRequest.new(name: "nope", role: "admin"))
    assert_equal(404, unknown.status)

    forbidden = engine.execute_command(
      SQLQL::Core::CommandRequest.new(name: "refund_payment", args: { "amount" => 100 }, role: "support")
    )
    assert_equal(403, forbidden.status)

    bad_type = engine.execute_command(
      SQLQL::Core::CommandRequest.new(name: "refund_payment", args: { "amount" => "100" }, role: "admin")
    )
    assert_equal(400, bad_type.status)

    unknown_arg = engine.execute_command(
      SQLQL::Core::CommandRequest.new(name: "refund_payment", args: { "amount" => 100, "extra" => 1 }, role: "admin")
    )
    assert_equal(400, unknown_arg.status)

    domain_err = engine.execute_command(
      SQLQL::Core::CommandRequest.new(name: "refund_payment", args: { "amount" => -5 }, role: "admin")
    )
    assert_equal(400, domain_err.status)
    assert_equal("amount must be positive", domain_err.error)

    exec_err = engine.execute_command(
      SQLQL::Core::CommandRequest.new(name: "refund_payment", args: { "amount" => 999 }, role: "admin")
    )
    assert_equal(500, exec_err.status)
    assert_equal("command execution failed", exec_err.error)
  end

  def test_command_registry_filters_visible_commands_by_role
    c1 = SQLQL::Core::CommandSpec.new(
      name: :open_cmd,
      handler: SQLQL::Core::RubyCommand.new { |_a, _c| true }
    )
    c2 = SQLQL::Core::CommandSpec.new(
      name: :admin_cmd,
      allowed_roles: %w[admin],
      handler: SQLQL::Core::RubyCommand.new { |_a, _c| true }
    )
    registry = SQLQL::Core::CommandRegistry.new(commands: [c1, c2])

    support_names = registry.visible_for_role("support").map { |c| c.name }
    admin_names = registry.visible_for_role("admin").map { |c| c.name }

    assert_equal(["open_cmd"], support_names)
    assert_equal(%w[open_cmd admin_cmd], admin_names)
  end

  def test_stored_proc_command_rejects_unsafe_identifiers
    assert_raise(ArgumentError) do
      SQLQL::Core::StoredProcCommand.new(schema: "public; DROP TABLE users", function_name: "ok")
    end

    assert_raise(ArgumentError) do
      SQLQL::Core::StoredProcCommand.new(schema: "public", function_name: "bad-name()")
    end
  end
end
