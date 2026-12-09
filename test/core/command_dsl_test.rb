# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class CoreCommandDslTest < Test::Unit::TestCase
  class RecordingExecutor
    attr_reader :calls

    def initialize(result: [{ "status" => "cancelled" }])
      @result = result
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
      @result
    end
  end

  def test_compiles_plpgsql_security_definer_with_search_path_revoke_and_grant
    compiled = SQLQL::Core::CommandDSL.define(:cancel_order) do |c|
      c.description "Cancel a pending order"
      c.schema "app"
      c.allowed_roles %w[support admin]
      c.requires_confirmation true

      order_id = c.arg :order_id, :bigint, description: "Order ID"
      reason = c.arg :reason, :text, required: false
      actor_id = c.ctx :user_id, :bigint

      current_status = c.var :current_status, :text

      c.select_into current_status, "SELECT status FROM public.orders WHERE id = #{order_id} FOR UPDATE"
      c.guard "#{current_status} IS NOT NULL", error: "order not found", errcode: "P0002"
      c.guard "#{current_status} = #{c.lit('pending')}", error: "only pending orders can be cancelled"

      c.update :orders do |u|
        u.set({ status: c.lit("cancelled"), cancel_reason: reason, cancelled_by: actor_id, updated_at: "NOW()" })
        u.where "id = #{order_id}"
      end

      c.insert_into :order_events do |i|
        i.values({ order_id: order_id, actor_id: actor_id, kind: c.lit("cancelled"), note: reason })
      end

      c.returns :jsonb
      c.return_expr "jsonb_build_object('order_id', #{order_id}, 'status', 'cancelled')"
    end

    sql = compiled.to_sql(owner: "sqlql_writer", app_role: "sqlql_app")

    assert_match(/CREATE OR REPLACE FUNCTION "app"\."cmd_cancel_order"\(/, sql)
    assert_match(/p_order_id bigint/, sql)
    assert_match(/p_reason text DEFAULT NULL/, sql)
    assert_match(/p_ctx_user_id bigint DEFAULT NULL/, sql)
    assert_match(/RETURNS jsonb/, sql)
    assert_match(/LANGUAGE plpgsql/, sql)
    assert_match(/SECURITY DEFINER/, sql)
    assert_match(/SET search_path = pg_catalog, app/, sql)
    assert_match(/v_current_status text;/, sql)
    assert_match(/SELECT status INTO v_current_status FROM public\.orders WHERE id = p_order_id FOR UPDATE;/, sql)
    assert_match(/IF NOT \(v_current_status IS NOT NULL\) THEN/, sql)
    assert_match(/RAISE EXCEPTION 'order not found' USING ERRCODE = 'P0002';/, sql)
    assert_match(/IF NOT \(v_current_status = 'pending'\) THEN/, sql)
    assert_match(/UPDATE "public"\."orders" SET status = 'cancelled', cancel_reason = p_reason, cancelled_by = p_ctx_user_id, updated_at = NOW\(\) WHERE id = p_order_id;/, sql)
    assert_match(/INSERT INTO "public"\."order_events" \(order_id, actor_id, kind, note\) VALUES \(p_order_id, p_ctx_user_id, 'cancelled', p_reason\);/, sql)
    assert_match(/RETURN jsonb_build_object\('order_id', p_order_id, 'status', 'cancelled'\);/, sql)
    assert_match(/ALTER FUNCTION "app"\."cmd_cancel_order"\(bigint, text, bigint\) OWNER TO sqlql_writer;/, sql)
    assert_match(/REVOKE ALL ON FUNCTION "app"\."cmd_cancel_order"\(bigint, text, bigint\) FROM PUBLIC;/, sql)
    assert_match(/GRANT EXECUTE ON FUNCTION "app"\."cmd_cancel_order"\(bigint, text, bigint\) TO sqlql_app;/, sql)

    assert_equal('DROP FUNCTION IF EXISTS "app"."cmd_cancel_order"(bigint, text, bigint);', compiled.to_drop_sql)
  end

  def test_compiles_language_sql_shorthand_and_delete_from
    compiled = SQLQL::Core::CommandDSL.define(:archive_post) do |c|
      c.schema "app"
      c.language :sql
      c.returns "TABLE(id bigint)"

      post_id = c.arg :post_id, :bigint
      c.delete_from :drafts do |d|
        d.where "id = #{post_id}"
        d.returning "id"
      end
    end

    sql = compiled.to_sql(app_role: "sqlql_app")
    assert_match(/LANGUAGE sql/, sql)
    assert_match(/SECURITY DEFINER/, sql)
    assert_match(/SET search_path = pg_catalog, app/, sql)
    assert_match(/DELETE FROM "public"\."drafts" WHERE id = p_post_id RETURNING id;/, sql)
    assert_no_match(/BEGIN/, sql)
    assert_match(/REVOKE ALL ON FUNCTION "app"\."cmd_archive_post"\(bigint\) FROM PUBLIC;/, sql)
  end

  def test_to_command_spec_separates_client_args_and_context_args
    compiled = SQLQL::Core::CommandDSL.define(:create_comment) do |c|
      c.schema "app"
      c.allowed_roles %w[member]
      body = c.arg :body, :text
      author_id = c.ctx :user_id, :bigint
      c.returns :jsonb
      c.return_expr "jsonb_build_object('body', #{body}, 'author_id', #{author_id})"
    end

    spec = compiled.to_command_spec
    assert_equal("create_comment", spec.name)
    assert_equal(["body"], spec.args.map { |a| a.name })

    executor = RecordingExecutor.new(result: [{ "ok" => true }])
    schema = SQLQL::Core::Schema.new(tables: [])
    registry = SQLQL::Core::CommandRegistry.new(commands: [spec])
    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor,
      command_registry: registry
    )

    # Client cannot spoof ctx arg user_id
    spoof = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "create_comment",
        args: { "body" => "hi", "user_id" => 999 },
        context: { user_id: 7 },
        role: "member"
      )
    )
    assert_equal(400, spoof.status)
    assert_match(/unknown argument: user_id/, spoof.error)

    # Valid call injects context[:user_id] automatically after client args
    ok = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "create_comment",
        args: { "body" => "hello" },
        context: { user_id: 7 },
        role: "member",
        request_id: "req-dsl-1"
      )
    )
    assert_true(ok.ok?)
    assert_equal(1, executor.calls.length)
    assert_equal(["hello", 7], executor.calls.first[:params])
    assert_equal("app", executor.calls.first[:schema])
    assert_equal("cmd_create_comment", executor.calls.first[:function_name])
  end

  def test_compiles_plpgsql_returning_into_for_insert_update_and_delete
    compiled = SQLQL::Core::CommandDSL.define(:upsert_and_audit) do |c|
      c.schema "app"
      c.returns :jsonb

      title = c.arg :title, :text
      user_id = c.ctx :user_id, :bigint
      created = c.var :created, :jsonb
      updated_id = c.var :updated_id, :bigint
      deleted_id = c.var :deleted_id, :bigint

      c.insert_into :posts do |i|
        i.values({ user_id: user_id, title: title })
        i.returning_into "jsonb_build_object('id', id, 'title', title)", created
      end

      c.update :posts do |u|
        u.set({ title: title })
        u.where "user_id = #{user_id}"
        u.returning_into "id", updated_id
      end

      c.delete_from :drafts do |d|
        d.where "user_id = #{user_id}"
        d.returning "id", into: deleted_id
      end

      c.return_expr created
    end

    sql = compiled.to_sql(owner: "sqlql_writer", app_role: "sqlql_app")
    assert_match(/LANGUAGE plpgsql/, sql)
    assert_match(/INSERT INTO "public"\."posts" \(user_id, title\) VALUES \(p_ctx_user_id, p_title\) RETURNING jsonb_build_object\('id', id, 'title', title\) INTO v_created;/, sql)
    assert_match(/UPDATE "public"\."posts" SET title = p_title WHERE user_id = p_ctx_user_id RETURNING id INTO v_updated_id;/, sql)
    assert_match(/DELETE FROM "public"\."drafts" WHERE user_id = p_ctx_user_id RETURNING id INTO v_deleted_id;/, sql)
    assert_match(/RETURN v_created;/, sql)
  end

  def test_rejects_unsafe_identifiers_and_errcodes
    assert_raise(ArgumentError) do
      SQLQL::Core::CommandDSL.define("bad;name") { |_c| nil }
    end

    assert_raise(ArgumentError) do
      SQLQL::Core::CommandDSL.define(:ok_cmd) do |c|
        c.guard "true", error: "boom", errcode: "INVALID'; DROP"
      end
    end

    assert_raise(ArgumentError) do
      SQLQL::Core::CommandDSL.define(:ok_cmd) do |c|
        c.arg :id, "bigint; DROP TABLE users"
      end
    end
  end
end
