# frozen_string_literal: true

require_relative "../test_helper"

class CoreValidatorTest < Test::Unit::TestCase
  class FakeParser
    def initialize(response)
      @response = response
    end

    def parse(_sql)
      raise @response if @response.is_a?(Exception)

      @response
    end
  end

  def test_empty_query_rejected
    validator = SQLQL::Core::Validator.new(allowed_tables: %w[users], parser: FakeParser.new(nil))
    result = validator.validate("   ")
    assert_false(result.valid?)
    assert_equal("empty query", result.error)
  end

  def test_parse_error_rejected
    parser = FakeParser.new(SQLQL::Core::Parser::ParseError.new("syntax error"))
    validator = SQLQL::Core::Validator.new(allowed_tables: %w[users], parser: parser)
    result = validator.validate("SELECT FROM")
    assert_false(result.valid?)
    assert_match(/parse error/, result.error)
  end

  def test_non_recursive_self_referencing_cte_does_not_bypass_whitelist
    # Equivalent to: WITH secret_keys AS (SELECT * FROM secret_keys) SELECT * FROM secret_keys
    cte_body = SQLQL::Core::Parser::SelectNode.new(
      table_refs: [SQLQL::Core::Parser::TableRef.new(name: "secret_keys")]
    )
    root = SQLQL::Core::Parser::SelectNode.new(
      recursive_cte: false,
      cte_defs: [SQLQL::Core::Parser::CteDef.new(name: "secret_keys", query: cte_body)],
      table_refs: [SQLQL::Core::Parser::TableRef.new(name: "secret_keys")]
    )
    parsed = SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    validator = SQLQL::Core::Validator.new(allowed_tables: %w[users], parser: FakeParser.new(parsed))

    result = validator.validate("WITH secret_keys AS (SELECT * FROM secret_keys) SELECT * FROM secret_keys")
    assert_false(result.valid?)
    assert_match(/secret_keys/, result.error)
  end

  def test_recursive_cte_can_reference_itself
    cte_body = SQLQL::Core::Parser::SelectNode.new(
      table_refs: [SQLQL::Core::Parser::TableRef.new(name: "nums")]
    )
    root = SQLQL::Core::Parser::SelectNode.new(
      recursive_cte: true,
      cte_defs: [SQLQL::Core::Parser::CteDef.new(name: "nums", query: cte_body)],
      table_refs: [SQLQL::Core::Parser::TableRef.new(name: "nums")]
    )
    parsed = SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    validator = SQLQL::Core::Validator.new(allowed_tables: %w[users], parser: FakeParser.new(parsed))

    result = validator.validate("WITH RECURSIVE nums AS (SELECT 1 UNION ALL SELECT * FROM nums) SELECT * FROM nums")
    assert_true(result.valid?)
  end
end
