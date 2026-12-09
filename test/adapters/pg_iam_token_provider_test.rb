# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg/iam_token_provider"
require "sqlql/adapters/pg/executor"

class PgIamTokenProviderTest < Test::Unit::TestCase
  def test_caches_and_refreshes_short_lived_iam_token_before_expiry
    now = 1_700_000_000
    calls = 0
    provider = SQLQL::Adapters::Pg::IamTokenProvider.new(
      ttl_seconds: 900,
      refresh_margin_seconds: 60,
      clock: -> { now },
      fetcher: lambda do
        calls += 1
        "iam-token-#{calls}"
      end
    )

    assert_equal("iam-token-1", provider.token)
    assert_equal("iam-token-1", provider.token)
    assert_equal(1, calls)

    # Within refresh margin (900 - 60 = 840s) -> refreshes automatically
    now += 850
    assert_equal("iam-token-2", provider.token)
    assert_equal(2, calls)

    provider.invalidate!
    assert_equal("iam-token-3", provider.token)
    assert_equal(3, calls)
  end

  def test_aws_rds_sigv4_token_builder_generates_presigned_rds_connect_token
    builder = SQLQL::Adapters::Pg::AwsRdsTokenBuilder.new(
      host: "mydb.cluster-ro-abc.ap-northeast-1.rds.amazonaws.com",
      port: 5432,
      region: "ap-northeast-1",
      username: "sqlql_reader",
      access_key_id: "AKIAEXAMPLE",
      secret_access_key: "secret-key-example",
      session_token: "session-tok-123",
      clock: -> { Time.utc(2026, 12, 9, 12, 0, 0) }
    )

    token = builder.call
    assert_match(/\Amydb\.cluster-ro-abc\.ap-northeast-1\.rds\.amazonaws\.com:5432\/\?/, token)
    assert_includes(token, "Action=connect")
    assert_includes(token, "DBUser=sqlql_reader")
    assert_includes(token, "X-Amz-Algorithm=AWS4-HMAC-SHA256")
    assert_includes(token, "X-Amz-Expires=900")
    assert_includes(token, "X-Amz-Security-Token=session-tok-123")
    assert_match(/X-Amz-Signature=[0-9a-f]{64}/, token)
  end

  def test_pg_executor_injects_password_provider_token_into_connection_url
    captured_urls = []
    fake_result = Object.new
    def fake_result.ntuples; 1; end
    def fake_result.getvalue(_t, _f); '[{"id":1}]'; end

    fake_conn = Object.new
    fake_conn.define_singleton_method(:transaction) { |&blk| blk.call(self) }
    fake_conn.define_singleton_method(:exec) { |_sql| fake_result }
    fake_conn.define_singleton_method(:close) { nil }

    provider = SQLQL::Adapters::Pg::IamTokenProvider.new(fetcher: -> { "fresh_iam_tok" })
    executor = SQLQL::Adapters::Pg::Executor.new(
      read_url: "postgres://sqlql_reader@mydb.rds.amazonaws.com:5432/app?sslmode=require",
      read_password_provider: provider,
      connection_factory: lambda do |conn_url|
        captured_urls << conn_url
        fake_conn
      end
    )

    rows = executor.execute("SELECT JSON_AGG(t) FROM (SELECT 1 AS id) t")
    assert_equal([{ "id" => 1 }], rows)
    assert_equal(1, captured_urls.length)
    assert_includes(captured_urls.first, "sqlql_reader:fresh_iam_tok@mydb.rds.amazonaws.com:5432/app?sslmode=require")
  end
end
