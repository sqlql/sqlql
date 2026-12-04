# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

# Ported and extended adversarial attack catalog from sqlql-lab.
class PgQueryAdversarialTest < Test::Unit::TestCase
  ALLOWED_TABLES = %w[users posts comments].freeze

  def setup
    @parser = SQLQL::Adapters::PgQuery::Parser.new
    @validator = SQLQL::Core::Validator.new(allowed_tables: ALLOWED_TABLES, parser: @parser)
  end

  def test_subquery_and_cte_and_union_referencing_disallowed_table_blocked
    assert_false(@validator.validate("SELECT * FROM (SELECT * FROM secret_keys) sub").valid?)
    assert_false(@validator.validate("WITH x AS (SELECT * FROM secret_keys) SELECT * FROM x").valid?)
    assert_false(@validator.validate("SELECT id FROM users UNION SELECT id FROM secret_keys").valid?)
  end

  def test_schema_qualified_access_blocked
    assert_false(@validator.validate("SELECT * FROM pg_catalog.pg_user").valid?)
    assert_false(@validator.validate("SELECT * FROM information_schema.tables").valid?)
    assert_false(@validator.validate("SELECT * FROM public.users").valid?)
  end

  def test_mutation_queries_and_mutation_ctes_blocked
    assert_false(@validator.validate("DELETE FROM users").valid?)
    assert_false(@validator.validate("COPY (SELECT 1) TO STDOUT").valid?)
    assert_false(@validator.validate("WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d").valid?)
  end

  def test_decoy_cte_in_subquery_or_union_branch_cannot_bypass_whitelist
    decoy_subquery = "SELECT * FROM secret_keys real_ref, (WITH secret_keys AS (SELECT 1) SELECT * FROM secret_keys) decoy"
    res1 = @validator.validate(decoy_subquery)
    assert_false(res1.valid?)
    assert_match(/secret_keys/, res1.error)

    decoy_union = "(WITH secret_keys AS (SELECT 1 AS id) SELECT id FROM secret_keys) UNION SELECT id FROM secret_keys"
    res2 = @validator.validate(decoy_union)
    assert_false(res2.valid?)
    assert_match(/secret_keys/, res2.error)
  end

  def test_shadowing_whitelisted_table_still_gets_upstream_policy_cte
    schema = SQLQL::Core::Schema.new(
      tables: [
        SQLQL::Core::TableConfig.new(name: :users, columns: %w[id], policy: ->(ctx, q) { "id = #{q.literal(ctx[:uid])}" }),
        SQLQL::Core::TableConfig.new(name: :posts, columns: %w[id], policy: ->(ctx, q) { "user_id = #{q.literal(ctx[:uid])}" })
      ]
    )
    builder = SQLQL::Core::CTEBuilder.new(schema: schema, context: { uid: 1 }, parser: @parser)
    sql = "WITH users AS (SELECT * FROM posts), posts AS (SELECT * FROM users) SELECT * FROM users, posts"
    wrapped = builder.build(sql)

    assert_match(/"users" AS \(SELECT id FROM public\.users WHERE id = 1\)/, wrapped)
    assert_match(/"posts" AS \(SELECT id FROM public\.posts WHERE user_id = 1\)/, wrapped)
  end

  def test_obfuscation_comments_unicode_dollar_quoting_and_multi_statement
    assert_false(@validator.validate("SELECT * FROM SECRET_KEYS").valid?)
    assert_false(@validator.validate("SELECT * FROM /* users */ secret_keys").valid?)
    assert_false(@validator.validate(%q{SELECT * FROM U&"secret_keys"}).valid?)
    assert_false(@validator.validate("SELECT 1; DROP TABLE users").valid?)

    assert_true(@validator.validate(%q{SELECT $tag$; DROP TABLE users; $tag$ AS x FROM users}).valid?)
    assert_true(@validator.validate("SELECT 1;").valid?)
    assert_true(@validator.validate("SELECT ';' AS x").valid?)
  end
end
