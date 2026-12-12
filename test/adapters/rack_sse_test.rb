# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "rack"
require "sqlql/adapters/pg_query/parser"
require "sqlql/adapters/rack/app"
require "sqlql/adapters/rack/sse"

class RackSseTest < Test::Unit::TestCase
  data("POST" => "POST", "QUERY" => "QUERY")
  def test_sqlql_with_emit_changes_streams_sse_snapshot_and_updates(method)
    rows = [{ "id" => 1, "title" => "Initial" }]
    executor = Object.new
    executor.define_singleton_method(:execute) { |_sql| rows.map { |r| r.dup } }

    schema = SQLQL::Core::Schema.new(
      tables: [SQLQL::Core::TableConfig.new(name: :posts, columns: %w[id title])]
    )
    engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor
    )
    live_manager = SQLQL::Core::LiveQueryManager.new(engine: engine)

    app = SQLQL::Adapters::Rack::App.new(
      engine: engine,
      live_query_manager: live_manager,
      sse_max_events: 2
    )

    # Trigger a change on a background thread once initial snapshot is read
    env = Rack::MockRequest.env_for(
      "/sqlql",
      method: method,
      "CONTENT_TYPE" => "application/sql",
      "HTTP_X_REQUEST_ID" => "req-sse-1",
      input: "SELECT id, title FROM posts EMIT CHANGES"
    )
    status, headers, body = app.call(env)

    assert_equal(200, status)
    assert_equal("text/event-stream; charset=utf-8", headers["content-type"])
    assert_equal("no-cache", headers["cache-control"])

    chunks = []
    body.each do |chunk|
      chunks << chunk
      if chunks.length == 1
        rows << { "id" => 2, "title" => "Live!" }
        live_manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "posts", operation: :insert, record_id: 2))
      end
    end

    assert_equal(2, chunks.length)
    assert_match(/\Aevent: snapshot\ndata: /, chunks[0])
    assert_match(/\Aevent: update\ndata: /, chunks[1])
    assert_includes(chunks[1], '"title":"Live!"')
  end
end
