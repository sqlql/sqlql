# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/http_signature"

class HTTPSignatureStructuredFieldsTest < Test::Unit::TestCase
  SF = SQLQL::Adapters::HTTPSignature::StructuredFields

  def test_parses_signature_input_dictionary
    dict = SF.parse_dictionary(
      'sig1=("@method" "@authority" "content-digest");created=1618884473;keyid="test-key";tag=app'
    )

    assert_equal(["sig1"], dict.keys)
    list = dict["sig1"]
    assert_kind_of(SF::InnerList, list)
    assert_equal(["@method", "@authority", "content-digest"], list.items.map(&:value))
    assert_equal(
      [["created", 1_618_884_473], ["keyid", "test-key"], ["tag", SF::Token.new(value: "app")]],
      list.params
    )
  end

  def test_parses_byte_sequences_and_multiple_members
    dict = SF.parse_dictionary("a=:aGVsbG8=:, b=:d29ybGQ=: ,c=?0, d")

    assert_equal("hello", dict["a"].value.bytes)
    assert_equal("world", dict["b"].value.bytes)
    assert_equal(false, dict["c"].value)
    assert_equal(true, dict["d"].value)
  end

  def test_parses_component_parameters_and_string_escapes
    dict = SF.parse_dictionary('s=("a\\"b";sf "x";key="k\\\\");n=-12')

    list = dict["s"]
    assert_equal('a"b', list.items[0].value)
    assert_equal([["sf", true]], list.items[0].params)
    assert_equal([["key", "k\\"]], list.items[1].params)
    assert_equal([["n", -12]], list.params)
  end

  def test_later_duplicate_key_wins
    dict = SF.parse_dictionary("a=1, a=2")

    assert_equal(2, dict["a"].value)
  end

  data(
    "trailing comma" => "a=1,",
    "unterminated string" => 'a="x',
    "unterminated inner list" => 'a=("x"',
    "unterminated byte sequence" => "a=:aGVsbG8=",
    "invalid base64" => "a=:!!!:",
    "uppercase key" => "A=1",
    "non-ascii string" => "a=\"\u3042\"",
    "control character" => "a=\"x\ny\"",
    "decimal" => "a=1.5",
    "oversized integer" => "a=1234567890123456",
    "garbage after member" => "a=1 b=2",
    "empty" => ""
  )
  def test_rejects_malformed_input(input)
    assert_raise(SF::ParseError) { SF.parse_dictionary(input) }
  end

  def test_serializes_inner_list_canonically
    list = SF::InnerList.new(
      items: [
        SF::Item.new(value: "@method", params: []),
        SF::Item.new(value: "x", params: [["key", "a\"b"], ["sf", true]])
      ],
      params: [["created", 1], ["keyid", "k"], ["tag", SF::Token.new(value: "app")], ["flag", false]]
    )

    assert_equal(
      '("@method" "x";key="a\\"b";sf);created=1;keyid="k";tag=app;flag=?0',
      SF.serialize_inner_list(list)
    )
  end

  def test_round_trips_rfc_signature_input
    raw = '("date" "@method" "@path" "@authority" "content-type" "content-length")' \
          ';created=1618884473;keyid="test-key-ed25519"'

    assert_equal(raw, SF.serialize_inner_list(SF.parse_dictionary("sig-b26=#{raw}")["sig-b26"]))
  end
end
