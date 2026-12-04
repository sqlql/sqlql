# frozen_string_literal: true

require_relative "../test_helper"

class AuditTest < Test::Unit::TestCase
  def test_why_present
    event = SQLQL::Core::AuditEvent.new(
      request_id: "req-123",
      kind: :query,
      actor: "agent:support-bot",
      why: "Check order history for refund ticket #4821",
      statement: "SELECT * FROM orders"
    )

    assert_true(event.why_present?)
    assert_equal("/* sqlql_req=req-123 */", event.sql_correlation_comment)
  end

  def test_blank_why_is_not_present
    event = SQLQL::Core::AuditEvent.new(
      request_id: "req-124",
      kind: :query,
      actor: "agent:support-bot",
      why: "   ",
      statement: "SELECT 1"
    )

    assert_false(event.why_present?)
  end
end
