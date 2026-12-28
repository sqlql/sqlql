# frozen_string_literal: true

require "test/unit"
require "active_record"
require "rack"
require "timeout"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"

class RailsQueryProbeTest < Test::Unit::TestCase
  class Post < ActiveRecord::Base
    establish_connection(adapter: "sqlite3", database: ":memory:")
    connection.create_table(:posts) { |t| t.string :title }
  end

  def setup
    @rows = [{ "id" => 1, "title" => "O'Brien" }]
    @executed = []
    schema = SQLQL::Core::Schema.new(tables: [
      SQLQL::Core::TableConfig.new(name: :posts, columns: %w[id title])
    ])
    engine = SQLQL::Core::Engine.new(schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new, executor: self)
    @manager = SQLQL::Core::LiveQueryManager.new(engine: engine)
    @app = SQLQL::Adapters::Rack::App.new(engine: engine,
      live_query_manager: @manager, sse_max_events: 2)
    @scope = Post.select(:id, :title).where(title: "O'Brien").order(:id).limit(5)
  end

  # Parse the final PostgreSQL statement but supply deterministic rows.
  def execute(sql)
    PgQuery.parse(sql)
    @executed << sql
    @rows.map(&:dup)
  end

  def test_read
    status, headers, body = request(@scope)
    assert_equal 200, status
    assert_match %r{application/json}, headers["content-type"]
    assert_equal @rows, JSON.parse(body.join)
    assert_include @executed.fetch(0), @scope.to_sql
    assert_include @scope.to_sql, "O''Brien"
  end

  def test_server_rejects_unregistered_source
    status, = request(Post.from("other_posts").select("other_posts.id"))
    assert_equal 400, status
    assert_empty @executed
  end

  def test_live
    status, headers, body = request(@scope, live: true)
    assert_equal 200, status
    assert_match %r{text/event-stream}, headers["content-type"]
    events = []
    Timeout.timeout(2) do
      body.each do |chunk|
        event, data = chunk.lines
        events << [event.chomp, JSON.parse(data.delete_prefix("data: "))["rows"].size]
        next unless events.size == 1

        @rows << { "id" => 2, "title" => "O'Brien" }
        @manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "posts", operation: :insert))
      end
    end
    assert_equal [["event: snapshot", 1], ["event: update", 2]], events
    assert_equal 0, @manager.subscription_count
  end

  def test_close_before_first_event
    status, _, body = request(@scope, live: true)
    assert_equal 200, status
    assert_equal 1, @manager.subscription_count
    body.close
    assert_equal 0, @manager.subscription_count
  end

  private

  def request(relation, live: false)
    sql = relation.to_sql
    sql = "#{sql} EMIT CHANGES" if live
    @app.call(Rack::MockRequest.env_for("/sqlql", method: "QUERY",
      "CONTENT_TYPE" => "application/sql", input: sql))
  end
end
