# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class CoreLiveQueryTest < Test::Unit::TestCase
  class MutableExecutor
    def initialize(rows_by_sql_matcher)
      @rows_by_sql_matcher = rows_by_sql_matcher
    end

    def execute(sql)
      @rows_by_sql_matcher.call(sql)
    end
  end

  def test_live_query_parser_extracts_emit_changes_clause
    live = SQLQL::Core::LiveQueryParser.parse("SELECT id, title FROM posts ORDER BY id DESC EMIT CHANGES;")
    assert_true(live.live?)
    assert_equal("SELECT id, title FROM posts ORDER BY id DESC", live.sql)

    lower = SQLQL::Core::LiveQueryParser.parse("  SELECT id FROM posts emit   changes  ")
    assert_true(lower.live?)
    assert_equal("SELECT id FROM posts", lower.sql)

    plain = SQLQL::Core::LiveQueryParser.parse("SELECT id FROM posts;")
    assert_false(plain.live?)
    assert_equal("SELECT id FROM posts;", plain.sql)
  end

  def test_live_query_manager_enforces_tenant_isolation_and_only_pushes_on_change
    posts_db = [
      { "id" => 1, "tenant_id" => 1, "title" => "Hello T1" },
      { "id" => 2, "tenant_id" => 2, "title" => "Hello T2" }
    ]

    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :posts,
          columns: %w[id tenant_id title],
          policy: ->(ctx, q) { "tenant_id = #{q.literal(ctx[:tenant_id])}" }
        ),
        SQLQL::Core::TableConfig.new(name: :logs, columns: %w[id msg])
      ]
    )

    executor = MutableExecutor.new(
      lambda do |wrapped_sql|
        if wrapped_sql.include?("tenant_id = 1")
          posts_db.select { |r| r["tenant_id"] == 1 }
        elsif wrapped_sql.include?("tenant_id = 2")
          posts_db.select { |r| r["tenant_id"] == 2 }
        else
          []
        end
      end
    )

    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor
    )
    manager = SQLQL::Core::LiveQueryManager.new(engine: engine)

    t1_updates = []
    t2_updates = []

    res1 = manager.subscribe(
      SQLQL::Core::QueryRequest.new(sql: "SELECT id, title FROM posts EMIT CHANGES", context: { tenant_id: 1 })
    ) { |upd| t1_updates << upd }
    assert_true(res1.ok?)
    assert_equal(1, t1_updates.length)
    assert_equal(:snapshot, t1_updates.first.event_type)
    assert_equal(1, t1_updates.first.rows.length)

    res2 = manager.subscribe(
      SQLQL::Core::QueryRequest.new(sql: "SELECT id, title FROM posts EMIT CHANGES", context: { tenant_id: 2 })
    ) { |upd| t2_updates << upd }
    assert_true(res2.ok?)

    # Unrelated table change triggers nothing
    manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "logs", operation: :insert))
    assert_equal(1, t1_updates.length)
    assert_equal(1, t2_updates.length)

    # Tenant 2 gets a new post -> ONLY Tenant 2 receives an update (zero cross-tenant push!)
    posts_db << { "id" => 3, "tenant_id" => 2, "title" => "Second T2" }
    emitted = manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "posts", operation: :insert, record_id: 3))
    assert_equal(1, emitted.length)
    assert_equal(1, t1_updates.length)
    assert_equal(2, t2_updates.length)
    assert_equal(:update, t2_updates.last.event_type)
    assert_equal(2, t2_updates.last.rows.length)

    # Unsubscribe stops future updates
    manager.unsubscribe(res2.subscription.id)
    posts_db << { "id" => 4, "tenant_id" => 2, "title" => "Third T2" }
    manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "posts", operation: :insert, record_id: 4))
    assert_equal(2, t2_updates.length)

    # ResyncEvent (after PG upgrade / failover / reconnect) re-evaluates all active subscriptions
    posts_db << { "id" => 5, "tenant_id" => 1, "title" => "Missed During Upgrade" }
    resync_emitted = manager.handle_change(SQLQL::Core::ChangeEvent.resync(lsn: "0/200"))
    assert_equal(1, resync_emitted.length)
    assert_equal(2, t1_updates.length)
    assert_equal(:update, t1_updates.last.event_type)
    assert_true(t1_updates.last.change_event.resync?)
    assert_equal(2, t1_updates.last.rows.length)
  end
end
