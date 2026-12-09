# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class CoreTypeInferrerTest < Test::Unit::TestCase
  def setup
    @parser = SQLQL::Adapters::PgQuery::Parser.new
    @label_policy = SQLQL::Core::LabelPolicy.new(
      roles: {
        support: :internal,
        admin: :pii
      }
    )
    @schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(
          name: :users,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :name, label: :public, type: "text"),
            SQLQL::Core::ColumnSpec.new(name: :active, label: :internal, type: "boolean"),
            SQLQL::Core::ColumnSpec.new(name: :email, label: :pii, type: "text")
          ]
        ),
        SQLQL::Core::TableConfig.new(
          name: :posts,
          columns: [
            SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :user_id, label: :public, type: "bigint"),
            SQLQL::Core::ColumnSpec.new(name: :title, label: :public, type: "text"),
            SQLQL::Core::ColumnSpec.new(name: :tags, label: :public, type: "text[]"),
            SQLQL::Core::ColumnSpec.new(name: :metadata, label: :internal, type: "jsonb")
          ]
        )
      ],
      label_policy: @label_policy
    )
    @inferrer = SQLQL::Core::TypeInferrer.new(schema: @schema, parser: @parser)
  end

  def test_infers_select_star_filtered_by_role_and_generates_typescript_and_rbs
    res = @inferrer.infer("SELECT * FROM users", role: "support")
    assert_equal(%w[id name active], res.fields.map { |f| f.name })
    assert_not_includes(res.fields.map { |f| f.name }, "email")

    ts = res.to_typescript(interface_name: "SupportUserRow")
    assert_includes(ts, "export interface SupportUserRow {")
    assert_includes(ts, "  id: number;")
    assert_includes(ts, "  name: string;")
    assert_includes(ts, "  active: boolean;")
    assert_no_match(/email/, ts)

    rbs = res.to_rbs(type_name: "support_user_row")
    assert_includes(rbs, "type support_user_row = {")
    assert_includes(rbs, "  id: Integer,")
    assert_includes(rbs, "  name: String,")
    assert_includes(rbs, "  active: bool")
  end

  def test_infers_joins_aliases_aggregates_and_arrays_and_jsonb
    sql = <<~SQL
      SELECT u.id AS user_id, p.title, p.tags, p.metadata, COUNT(*) AS post_count, 'v1' AS version
      FROM users u
      JOIN posts p ON p.user_id = u.id
      GROUP BY u.id, p.title, p.tags, p.metadata
    SQL

    res = @inferrer.infer(sql, role: "admin")
    by_name = {}
    res.fields.each { |f| by_name[f.name] = f.pg_type }

    assert_equal("bigint", by_name["user_id"])
    assert_equal("text", by_name["title"])
    assert_equal("text[]", by_name["tags"])
    assert_equal("jsonb", by_name["metadata"])
    assert_equal("bigint", by_name["post_count"])
    assert_equal("text", by_name["version"])

    ts = res.to_typescript(interface_name: "UserPostSummary")
    assert_includes(ts, "  tags: string[];")
    assert_includes(ts, "  metadata: Record<string, unknown>;")
    assert_includes(ts, "  post_count: number;")

    rbs = res.to_rbs(type_name: "user_post_summary")
    assert_includes(rbs, "  tags: Array[String],")
    assert_includes(rbs, "  metadata: Hash[String, untyped],")
  end
end
