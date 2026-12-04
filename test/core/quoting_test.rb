# frozen_string_literal: true

require_relative "../test_helper"

class QuotingTest < Test::Unit::TestCase
  def test_integer_and_float
    assert_equal("42", SQLQL::Core::Quoting.literal(42))
    assert_equal("3.14", SQLQL::Core::Quoting.literal(3.14))
  end

  def test_boolean_and_nil
    assert_equal("TRUE", SQLQL::Core::Quoting.literal(true))
    assert_equal("FALSE", SQLQL::Core::Quoting.literal(false))
    assert_equal("NULL", SQLQL::Core::Quoting.literal(nil))
  end

  def test_string_escaping
    assert_equal("'alice'", SQLQL::Core::Quoting.literal("alice"))
    assert_equal("'O''Brien'", SQLQL::Core::Quoting.literal("O'Brien"))
    assert_equal("'''; DROP TABLE users; --'", SQLQL::Core::Quoting.literal("'; DROP TABLE users; --"))
  end
end
