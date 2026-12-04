# frozen_string_literal: true

require_relative "../test_helper"

class SchemaTest < Test::Unit::TestCase
  def test_column_spec_defaults_to_public_label
    col = SQLQL::Core::ColumnSpec.new(name: :email)
    assert_equal("email", col.name)
    assert_equal(:public, col.label)
  end

  def test_table_config_extracts_column_names
    table = SQLQL::Core::TableConfig.new(
      name: :users,
      columns: [
        SQLQL::Core::ColumnSpec.new(name: :id, label: :public),
        SQLQL::Core::ColumnSpec.new(name: :email, label: :pii)
      ],
      raw_schema: "app_raw"
    )

    assert_equal("users", table.name)
    assert_equal(%w[id email], table.column_names)
    assert_equal("app_raw", table.raw_schema)
  end
end
