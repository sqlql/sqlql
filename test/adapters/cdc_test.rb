# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "sqlql/adapters/cdc/broker"
require "sqlql/adapters/cdc/pg_notify"
require "sqlql/adapters/cdc/pg_logical"

class CdcAdaptersTest < Test::Unit::TestCase
  class FakeListenConnection
    attr_reader :executed

    def initialize(notifications: [])
      @notifications = notifications.dup
      @executed = []
    end

    def exec(sql)
      @executed << sql
      []
    end

    def wait_for_notify(_timeout = nil)
      notif = @notifications.shift
      return nil if notif.nil?

      yield notif[:channel], notif[:pid], notif[:payload] if block_given?
      notif[:channel]
    end
  end

  def test_pg_notify_generates_trigger_sql_and_parses_notifications_via_broker
    ddl = SQLQL::Adapters::CDC::PgNotify.trigger_sql(table: :posts, schema: "public", channel: "sqlql_changes")
    assert_match(/CREATE OR REPLACE FUNCTION "public"\."sqlql_notify_posts"\(\)/, ddl)
    assert_match(/pg_notify\(\s*'sqlql_changes'/, ddl)
    assert_match(/CREATE TRIGGER "sqlql_trg_posts_changes"/, ddl)

    broker = SQLQL::Adapters::CDC::InMemoryBroker.new
    received = []
    broker.subscribe { |event| received << event }

    conn = FakeListenConnection.new(
      notifications: [
        {
          channel: "sqlql_changes",
          pid: 123,
          payload: JSON.generate({ schema: "public", table: "posts", op: "INSERT", id: 42 })
        }
      ]
    )

    listener = SQLQL::Adapters::CDC::PgNotify.new(connection: conn, channel: "sqlql_changes", broker: broker)
    listener.listen_once(timeout: 0.1)

    assert_includes(conn.executed, 'LISTEN "sqlql_changes"')
    assert_equal(1, received.length)
    assert_equal("posts", received.first.table)
    assert_equal(:insert, received.first.operation)
    assert_equal(42, received.first.record_id)

    # Reconnect & resync after PG restart/upgrade broadcasts ResyncEvent
    listener.reconnect_and_resync!
    assert_equal(2, received.length)
    assert_true(received.last.resync?)
  end

  def test_pg_logical_failover_slot_and_auto_recreate_emits_resync
    pg17_slot = SQLQL::Adapters::CDC::PgLogical.create_slot_sql(slot_name: "sqlql_slot", failover: true)
    assert_equal("SELECT pg_create_logical_replication_slot('sqlql_slot', 'pgoutput', false, false, true);", pg17_slot)

    broker = SQLQL::Adapters::CDC::InMemoryBroker.new
    received = []
    broker.subscribe { |ev| received << ev }

    executed = []
    fake_conn = Object.new
    fake_conn.define_singleton_method(:exec) do |sql|
      executed << sql
      []
    end

    logical = SQLQL::Adapters::CDC::PgLogical.new(broker: broker)
    status = logical.ensure_slot!(connection: fake_conn, slot_name: "sqlql_slot", failover: true)
    assert_equal({ created: true, resynced: true }, status)
    assert_includes(executed, pg17_slot)
    assert_equal(1, received.length)
    assert_true(received.first.resync?)
  end

  def test_pg_logical_decodes_pgoutput_relation_insert_update_delete_and_generates_ddl
    pub_sql = SQLQL::Adapters::CDC::PgLogical.publication_sql(publication: "sqlql_pub", tables: %i[users posts])
    assert_equal('CREATE PUBLICATION "sqlql_pub" FOR TABLE "public"."users", "public"."posts";', pub_sql)

    slot_sql = SQLQL::Adapters::CDC::PgLogical.create_slot_sql(slot_name: "sqlql_slot")
    assert_equal("SELECT pg_create_logical_replication_slot('sqlql_slot', 'pgoutput');", slot_sql)

    lag_sql = SQLQL::Adapters::CDC::PgLogical.slot_lag_sql(slot_name: "sqlql_slot")
    assert_match(/pg_replication_slots/, lag_sql)
    assert_match(/pg_wal_lsn_diff/, lag_sql)

    decoder = SQLQL::Adapters::CDC::PgLogical::PgOutputDecoder.new

    # Relation message 'R':
    # rel_id(4) + namespace\0 + relname\0 + replica_ident(1) + ncols(2) + [flags(1) + colname\0 + type_oid(4) + type_mod(4)]*
    rel_msg = +"R"
    rel_msg << [16384].pack("N")
    rel_msg << "public\x00posts\x00"
    rel_msg << "d"
    rel_msg << [2].pack("n")
    rel_msg << [1].pack("C") << "id\x00" << [20, -1].pack("NN")
    rel_msg << [0].pack("C") << "title\x00" << [25, -1].pack("NN")
    assert_nil(decoder.decode(rel_msg))

    # Begin message 'B': final_lsn(8) + commit_ts(8) + xid(4)
    begin_msg = "B" + [0x100, 0, 77].pack("Q>Q>N")
    assert_nil(decoder.decode(begin_msg))

    # Insert message 'I': rel_id(4) + 'N' + ncols(2) + ['t' + len(4) + val]*
    ins_msg = +"I"
    ins_msg << [16384].pack("N")
    ins_msg << "N"
    ins_msg << [2].pack("n")
    ins_msg << "t" << [2].pack("N") << "42"
    ins_msg << "t" << [5].pack("N") << "Hello"

    ins_event = decoder.decode(ins_msg)
    assert_not_nil(ins_event)
    assert_equal("public", ins_event.schema)
    assert_equal("posts", ins_event.table)
    assert_equal(:insert, ins_event.operation)
    assert_equal("42", ins_event.record_id)
    assert_equal({ "id" => "42", "title" => "Hello" }, ins_event.payload)
    assert_equal("0/100", ins_event.lsn)

    # Update message 'U': rel_id(4) + 'N' + tuple
    upd_msg = +"U"
    upd_msg << [16384].pack("N")
    upd_msg << "N"
    upd_msg << [2].pack("n")
    upd_msg << "t" << [2].pack("N") << "42"
    upd_msg << "t" << [7].pack("N") << "Updated"

    upd_event = decoder.decode(upd_msg)
    assert_equal(:update, upd_event.operation)
    assert_equal({ "id" => "42", "title" => "Updated" }, upd_event.payload)

    # Delete message 'D': rel_id(4) + 'K' + tuple
    del_msg = +"D"
    del_msg << [16384].pack("N")
    del_msg << "K"
    del_msg << [2].pack("n")
    del_msg << "t" << [2].pack("N") << "42"
    del_msg << "n"

    del_event = decoder.decode(del_msg)
    assert_equal(:delete, del_event.operation)
    assert_equal("42", del_event.record_id)
    assert_equal({ "id" => "42", "title" => nil }, del_event.payload)
  end
end
