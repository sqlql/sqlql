# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg/command_syncer"

class PgCommandSyncerTest < Test::Unit::TestCase
  class FakeSyncConnection
    attr_reader :executed, :exec_params_calls, :managed_rows

    def initialize(managed_rows: [])
      @managed_rows = managed_rows
      @executed = []
      @exec_params_calls = []
    end

    def transaction
      @executed << "BEGIN"
      res = yield self
      @executed << "COMMIT"
      res
    end

    def exec(sql)
      @executed << sql
      if sql.include?("SELECT command_name, signature, drop_sql FROM")
        @managed_rows
      else
        []
      end
    end

    def exec_params(sql, params)
      @exec_params_calls << { sql: sql, params: params }
      []
    end
  end

  def test_sync_applies_compiled_commands_and_prunes_stale_signatures
    cmd_v2 = SQLQL::Core::CommandDSL.define(:cancel_order) do |c|
      c.schema "app"
      order_id = c.arg :order_id, :bigint
      reason = c.arg :reason, :text
      c.returns :jsonb
      c.return_expr "jsonb_build_object('order_id', #{order_id}, 'reason', #{reason})"
    end

    conn = FakeSyncConnection.new(
      managed_rows: [
        {
          "command_name" => "cancel_order",
          "signature" => '"app"."cmd_cancel_order"(bigint)',
          "drop_sql" => 'DROP FUNCTION IF EXISTS "app"."cmd_cancel_order"(bigint);'
        },
        {
          "command_name" => "old_removed_cmd",
          "signature" => '"app"."cmd_old_removed_cmd"()',
          "drop_sql" => 'DROP FUNCTION IF EXISTS "app"."cmd_old_removed_cmd"();'
        }
      ]
    )

    syncer = SQLQL::Adapters::Pg::CommandSyncer.new(
      connection: conn,
      owner: "sqlql_writer",
      app_role: "sqlql_app"
    )

    plan = syncer.sync([cmd_v2], prune: true)
    assert_equal(['"app"."cmd_cancel_order"(bigint, text)'], plan.applied_signatures)
    assert_equal(
      ['"app"."cmd_cancel_order"(bigint)', '"app"."cmd_old_removed_cmd"()'],
      plan.pruned_signatures
    )

    assert(conn.executed.any? { |s| s.include?('CREATE TABLE IF NOT EXISTS "public"."sqlql_managed_functions"') })
    assert(conn.executed.any? { |s| s.include?('CREATE OR REPLACE FUNCTION "app"."cmd_cancel_order"') })
    assert(conn.executed.any? { |s| s.include?('DROP FUNCTION IF EXISTS "app"."cmd_cancel_order"(bigint);') })
    assert(conn.executed.any? { |s| s.include?('DROP FUNCTION IF EXISTS "app"."cmd_old_removed_cmd"();') })
  end

  def test_dry_run_returns_plan_without_mutating_database
    cmd = SQLQL::Core::CommandDSL.define(:ping) do |c|
      c.schema "app"
      c.returns :text
      c.return_expr "'pong'"
    end

    conn = FakeSyncConnection.new(managed_rows: [])
    syncer = SQLQL::Adapters::Pg::CommandSyncer.new(connection: conn, app_role: "sqlql_app")

    plan = syncer.sync([cmd], dry_run: true)
    assert_equal(['"app"."cmd_ping"()'], plan.applied_signatures)
    assert_equal(1, plan.statements.length)
    assert_match(/CREATE OR REPLACE FUNCTION "app"\."cmd_ping"/, plan.statements.first)
    assert_false(conn.executed.any? { |s| s.include?("CREATE OR REPLACE FUNCTION") })
  end
end
