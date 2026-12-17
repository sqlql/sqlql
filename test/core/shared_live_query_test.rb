# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class SharedLiveQueryTest < Test::Unit::TestCase
  SQL = "SELECT id FROM posts ORDER BY id"

  def setup
    @calls = []
    @events = []
    @value = 0
    @policy = "TRUE"
    schema = SQLQL::Core::Schema.new(tables: [
      SQLQL::Core::TableConfig.new(name: :posts, columns: %w[id], policy: ->(_ctx, _q) { @policy })
    ])
    @engine = SQLQL::Core::Engine.new(schema: schema, parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: self, audit_logger: self, require_why: true)
    @manager = SQLQL::Core::LiveQueryManager.new(engine: @engine, shared_queries: [SQL])
    @change = SQLQL::Core::ChangeEvent.new(table: "posts", operation: :update)
  end

  def execute(sql)
    @calls << sql
    raise SQLQL::Core::ExecutionError, "offline" if @fail

    [{ "id" => @value, "nested" => [+"safe"] }]
  end

  def record(event)
    @events << event
  end

  def subscribe(id, sql: SQL, context: {}, role: nil, actor: nil, acting_for: nil, &callback)
    req = SQLQL::Core::QueryRequest.new(sql: "#{sql} EMIT CHANGES", context: context, role: role,
      actor: actor, acting_for: acting_for, why: "watch #{id}", request_id: id)
    result = @manager.subscribe(req, &callback)
    assert_true(result.ok?)
    result.subscription
  end

  def test_one_execution_per_event_with_independent_history_and_audit
    first = subscribe("a")
    @value = 1
    second = subscribe("b")
    assert_equal(2, @calls.size)
    updates = @manager.handle_change(@change)
    assert_equal([first.id], updates.map(&:subscription_id))
    assert_equal(3, @calls.size)
    assert_equal([["a", "watch a"], ["b", "watch b"]], @events.last(2).map { |e| [e.request_id, e.why] })
    assert_empty(@manager.handle_change(@change))
    assert_equal(4, @calls.size)
    @manager.unsubscribe(second.id)
    @value = 2
    assert_equal([first.id], @manager.handle_change(@change).map(&:subscription_id))
  end

  def test_many_subscribers_and_mutable_callback_data
    subscribe("first") { |u| u.rows.first["nested"].first.replace("changed") if u.event_type == :update }
    199.times { |i| subscribe(i.to_s) }
    @value = 1
    updates = @manager.handle_change(SQLQL::Core::ChangeEvent.resync(lsn: "0/200"))
    assert_equal(201, @calls.size)
    assert_equal(200, updates.size)
    assert_equal(400, @events.size)
    assert_equal(["safe"], updates.last.rows.first["nested"])
    assert_empty(@manager.handle_change(@change))
  end

  def test_distinct_principals_and_unlisted_queries
    subscribe("a")
    subscribe("b", context: { tenant: 2 })
    subscribe("c", role: "admin")
    subscribe("d", actor: "other")
    subscribe("e", acting_for: "other")
    2.times { |i| subscribe("volatile#{i}", sql: "SELECT id, random() FROM posts") }
    @manager.handle_change(@change)
    assert_equal(14, @calls.size)
  end

  def test_default_preserves_independent_execution
    @manager = SQLQL::Core::LiveQueryManager.new(engine: @engine)
    subscribe("a")
    subscribe("b")
    @manager.handle_change(@change)
    assert_equal(4, @calls.size)
  end

  def test_policy_output_and_failed_execution
    subscribe("a") { |u| @policy = "FALSE" if u.event_type == :update }
    subscribe("b")
    @value = 1
    @manager.handle_change(@change)
    assert_equal(4, @calls.size)
    @fail = true
    assert_empty(@manager.handle_change(@change))
    assert_equal(6, @calls.size)
    @fail = false
    @value = 2
    assert_equal(2, @manager.handle_change(@change).size)
    assert_equal(7, @calls.size)
  end
end
