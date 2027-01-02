# frozen_string_literal: true

require_relative "../test_helper"
require "date"
require "sqlql/core/tabular"
require "sqlql/adapters/arrow"

class ArrowIPCTest < Test::Unit::TestCase
  Arrow = SQLQL::Adapters::Arrow

  def round_trip_column(type, values, oid: nil)
    col = SQLQL::Core::TabularColumn.new(name: "x", pg_type: type, pg_oid: oid)
    table = SQLQL::Core::TabularResult.new(columns: [col], column_values: [values])
    result = Arrow.decode_stream(Arrow.encode_stream(table, batch_size: 1))
    [result.schema.fields.first, result.column("x")]
  end

  def table(type, values)
    col = SQLQL::Core::TabularColumn.new(name: "x", pg_type: type)
    SQLQL::Core::TabularResult.new(columns: [col], column_values: [values])
  end

  # One Int64 column holding 0..7, written by pyarrow 27.0.0 with
  # IpcWriteOptions(compression="lz4").
  LZ4_STREAM = [
    "/////3gAAAAQAAAAAAAKAAwABgAFAAgACgAAAAABBAAMAAAACAAIAAAABAAIAAAABAAAAAEAAAAUAAAAEAAUAAgABgAHAAwAAAAQ",
    "ABAAAAAAAAECEAAAABwAAAAEAAAAAAAAAAEAAAB4AAAACAAMAAgABwAIAAAAAAAAAUAAAAD/////mAAAABQAAAAAAAAADAAYAAYA",
    "BQAIAAwADAAAAAADBAAcAAAAQAAAAAAAAAAAAAAADAAcABAABAAIAAwADAAAAEgAAAAcAAAAFAAAAAgAAAAAAAAAAAAAAAQABAAE",
    "AAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADwAAAAAAAAAAAAAAAEAAAAIAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAEIk0Y",
    "YECCJQAAABMAAQATAQgAEwIIABMDCAATBAgAEwUIABMGCACABwAAAAAAAAAAAAAAAAAAAP////8AAAAA"
  ].join.unpack1("m0")

  def test_decoder_rejects_compressed_record_batches
    error = assert_raise(Arrow::DecodeError) { Arrow.decode_stream(LZ4_STREAM) }
    assert_match(/compressed/, error.message)
  end

  def test_decoder_enforces_row_and_cell_limits_across_batches
    bytes = Arrow.encode_stream(table("int4", [1, 2, 3, 4]), batch_size: 2)
    file = Arrow.encode_file(table("int4", [1, 2, 3, 4]), batch_size: 2)

    assert_raise(Arrow::DecodeError) { Arrow.decode_stream(bytes, max_rows: 3) }
    assert_raise(Arrow::DecodeError) { Arrow.decode_stream(bytes, max_cells: 3) }
    assert_raise(Arrow::DecodeError) { Arrow.decode_file(file, max_rows: 3) }
    assert_equal([1, 2, 3, 4], Arrow.decode_stream(bytes, max_rows: 4, max_cells: 4).column("x"))
    assert_equal([1, 2, 3, 4], Arrow.decode_file(file, max_rows: nil, max_cells: nil).column("x"))

    # The totals belong to one input, not to the decoder instance
    decoder = Arrow::IPCDecoder.new(max_rows: 4)
    2.times { assert_equal(4, decoder.decode_stream(bytes).row_count) }
  end

  def test_corrupted_input_only_raises_decode_error
    [table("text", ["abc", nil, "de"]), table("int8", [1, nil, 3]), table("bool", [true, nil])].each do |source|
      bytes = Arrow.encode_stream(source)
      bytes.bytesize.times do |i|
        corrupted = bytes.dup
        corrupted.setbyte(i, corrupted.getbyte(i) ^ 0xFF)
        begin
          Arrow.decode_stream(corrupted)
        rescue Arrow::DecodeError
          nil
        end
      end
    end
  end

  def test_integers_outside_the_column_type_are_refused
    { "int2" => 2**15, "int4" => 2**40 + 7, "int8" => 2**63, "oid" => -1 }.each do |type, value|
      assert_raise(Arrow::EncodeError, type) { Arrow.encode_stream(table(type, [value])) }
    end
    _, decoded = round_trip_column("int4", [-(2**31), 2**31 - 1])
    assert_equal([-(2**31), 2**31 - 1], decoded)
  end

  def test_unrepresentable_values_raise_encode_error
    sql_ascii = "caf\xE9".b
    [table("text", [sql_ascii]), table("json", [{ "a" => Float::NAN }])].each do |source|
      assert_raise(Arrow::EncodeError) { Arrow.encode_stream(source) }
      error = assert_raise(Arrow::EncodeError) { Arrow.encode_file(source) }
      assert_not_match(/caf/, error.message)
    end
  end

  def test_unknown_oid_bypasses_inference_even_for_empty_results
    [[], [nil], [true], [42]].each do |values|
      field, decoded = round_trip_column("unknown", values, oid: 65000)
      assert_equal(Arrow::Types::UTF8, field.type)
      assert_equal({ "sqlql.pg_type" => "unknown", "sqlql.pg_oid" => "65000" }, field.metadata)
      assert_equal(values.map { |v| v&.to_s }, decoded)
    end
  end

  def test_special_temporal_values_preserve_whole_column_across_batches
    {
      "date" => ["2024-01-01", nil, "infinity"],
      "timestamp" => ["2000-01-01 00:00:00", "-infinity"],
      "timestamptz" => ["294247-01-10 13:00:54.775808+09"],
      "time" => ["00:00:00", "24:00:00"]
    }.each do |type, values|
      field, decoded = round_trip_column(type, values)
      assert_equal(Arrow::Types::UTF8, field.type)
      assert_equal({ "sqlql.pg_type" => type }, field.metadata)
      assert_equal(values, decoded)
    end
  end

  def test_gregorian_dates_and_timestamp_limits_after_offset
    dates = ["0001-01-01 BC", "1582-10-10", "10000-01-01"]
    assert_equal(%w[0000-01-01 1582-10-10 10000-01-01], round_trip_column("date", dates).last.map(&:to_s))
    times = ["294247-01-10 13:00:54.775807+09", "290309-12-21 19:59:05.224192+00 BC"]
    assert_equal([(1 << 63) - 1, -(1 << 63)], round_trip_column("timestamptz", times).last)
  end

  def test_invalid_time_is_rejected
    %w[24:00:01 12:60:00 12:00:60].each do |value|
      assert_raise(Arrow::EncodeError) { round_trip_column("time", [value]) }
    end
  end

  def test_decimal_exponents_and_rounding
    values = [0.00001, -1.25e-4, "0.1234e2", ".5", "1.", "5e-6", "1e-999999999"]
    assert_equal(%w[0.00001 -0.00013 12.34000 0.50000 1.00000 0.00001 0.00000],
                 round_trip_column("numeric(10,5)", values).last)
  end

  def test_decimal_precision_checked_before_packing
    ["999.995", "1e999999999", "1" * 1000 + ".555"].each do |value|
      assert_raise(Arrow::EncodeError) { round_trip_column("numeric(5,2)", [value]) }
    end
  end

  def build_all_types_tabular
    cols = [
      SQLQL::Core::TabularColumn.new(name: "b", pg_type: "bool", pg_oid: 16),
      SQLQL::Core::TabularColumn.new(name: "i16", pg_type: "int2", pg_oid: 21),
      SQLQL::Core::TabularColumn.new(name: "i32", pg_type: "int4", pg_oid: 23),
      SQLQL::Core::TabularColumn.new(name: "i64", pg_type: "int8", pg_oid: 20),
      SQLQL::Core::TabularColumn.new(name: "u32", pg_type: "oid", pg_oid: 26),
      SQLQL::Core::TabularColumn.new(name: "f32", pg_type: "float4", pg_oid: 700),
      SQLQL::Core::TabularColumn.new(name: "f64", pg_type: "float8", pg_oid: 701),
      SQLQL::Core::TabularColumn.new(name: "txt", pg_type: "text", pg_oid: 25),
      SQLQL::Core::TabularColumn.new(name: "bin", pg_type: "bytea", pg_oid: 17),
      SQLQL::Core::TabularColumn.new(name: "dt", pg_type: "date", pg_oid: 1082),
      SQLQL::Core::TabularColumn.new(name: "tm", pg_type: "time", pg_oid: 1083),
      SQLQL::Core::TabularColumn.new(name: "ts", pg_type: "timestamp", pg_oid: 1114),
      SQLQL::Core::TabularColumn.new(name: "tstz", pg_type: "timestamptz", pg_oid: 1184),
      SQLQL::Core::TabularColumn.new(name: "dec", pg_type: "numeric", pg_oid: 1700, pg_mod: (10 << 16) + 2 + 4),
      SQLQL::Core::TabularColumn.new(name: "unbounded_num", pg_type: "numeric", pg_oid: 1700, pg_mod: -1),
      SQLQL::Core::TabularColumn.new(name: "uid", pg_type: "uuid", pg_oid: 2950),
      SQLQL::Core::TabularColumn.new(name: "payload", pg_type: "jsonb", pg_oid: 3802)
    ]

    vals = [
      ["t", "f", nil, "t", "f"],
      ["-10", "0", nil, "32767", "-32768"],
      ["1", "-2", nil, "100000", "42"],
      ["9007199254740993", "-99", nil, "0", "1234567890123"],
      ["16384", "0", nil, "4000000000", "25"],
      ["1.5", "-0.25", nil, "NaN", "Infinity"],
      ["3.141592653589793", "-0.0", nil, "NaN", "-Infinity"],
      ["hello", "日本語🚀", nil, "", "world"],
      ["\\xdeadbeef", "\\x", nil, "\\x000102", "\\xff"],
      ["2026-12-29", "1970-01-01", nil, "1969-12-31", "2000-02-29"],
      ["00:00:00", "12:34:56.789123", nil, "23:59:59.999999", "01:02:03.4"],
      ["2026-12-29 10:15:30.123456", "1970-01-01 00:00:00", nil, "1969-12-31 23:59:59.5", "2024-01-02 03:04:05"],
      ["2026-12-29 19:15:30.123456+09", "1970-01-01 00:00:00+00", nil, "2026-12-29 05:15:30-05:00", "2026-12-29 15:45:30+05:30"],
      ["12345.67", "-0.05", nil, "0.00", "-99999999.99"],
      ["1234567890123456789012345678901234567890.12345", "NaN", nil, "-0.00000001", "42"],
      ["550e8400-e29b-41d4-a716-446655440000", nil, nil, "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"],
      ['{"a":1}', '[]', nil, '"str"', "true"]
    ]

    SQLQL::Core::TabularResult.new(columns: cols, column_values: vals, row_count: 5)
  end

  data("stream" => :stream, "file" => :file)
  def test_round_trip_all_supported_types_and_multi_batch(mode)
    tabular = build_all_types_tabular
    bytes = if mode == :stream
      SQLQL::Adapters::Arrow.encode_stream(tabular, batch_size: 2)
    else
      SQLQL::Adapters::Arrow.encode_file(tabular, batch_size: 2)
    end

    if mode == :file
      assert_equal("ARROW1\x00\x00".b, bytes.byteslice(0, 8))
      assert_equal("ARROW1".b, bytes.byteslice(bytes.bytesize - 6, 6))
    else
      assert_equal("\xFF\xFF\xFF\xFF\x00\x00\x00\x00".b, bytes.byteslice(bytes.bytesize - 8, 8))
    end

    decoded = mode == :stream ? SQLQL::Adapters::Arrow.decode_stream(bytes) : SQLQL::Adapters::Arrow.decode_file(bytes)
    assert_equal(3, decoded.batches.length)
    assert_equal([2, 2, 1], decoded.batches.map { |b| b.row_count })
    assert_equal(5, decoded.row_count)

    assert_equal([true, false, nil, true, false], decoded.column("b"))
    assert_equal([-10, 0, nil, 32_767, -32_768], decoded.column("i16"))
    assert_equal([1, -2, nil, 100_000, 42], decoded.column("i32"))
    assert_equal([9_007_199_254_740_993, -99, nil, 0, 1_234_567_890_123], decoded.column("i64"))
    assert_equal([16_384, 0, nil, 4_000_000_000, 25], decoded.column("u32"))

    f32 = decoded.column("f32")
    assert_in_delta(1.5, f32[0], 1e-6)
    assert_in_delta(-0.25, f32[1], 1e-6)
    assert_nil(f32[2])
    assert_true(f32[3].nan?)
    assert_equal(Float::INFINITY, f32[4])

    f64 = decoded.column("f64")
    assert_in_delta(3.141592653589793, f64[0], 1e-12)
    assert_nil(f64[2])
    assert_true(f64[3].nan?)
    assert_equal(-Float::INFINITY, f64[4])

    assert_equal(["hello", "日本語🚀", nil, "", "world"], decoded.column("txt"))
    assert_equal(["\xDE\xAD\xBE\xEF".b, "".b, nil, "\x00\x01\x02".b, "\xFF".b], decoded.column("bin"))
    assert_equal([Date.new(2026, 12, 29), Date.new(1970, 1, 1), nil, Date.new(1969, 12, 31), Date.new(2000, 2, 29)], decoded.column("dt"))
    assert_equal([0, 45_296_789_123, nil, 86_399_999_999, 3_723_400_000], decoded.column("tm"))

    # Pre-1970 timestamp with .5 fractional seconds: -500_000 us before epoch
    ts = decoded.column("ts")
    assert_equal(0, ts[1])
    assert_nil(ts[2])
    assert_equal(-500_000, ts[3])

    # Timestamptz: rows 3 (-05:00) and 4 (+05:30) represent the exact same UTC instant
    tstz = decoded.column("tstz")
    assert_equal(0, tstz[1])
    assert_equal(tstz[3], tstz[4])
    assert_equal(tstz[0] - 123_456, tstz[3])

    assert_equal(["12345.67", "-0.05", nil, "0.00", "-99999999.99"], decoded.column("dec"))
    assert_equal(SQLQL::Adapters::Arrow::Types.decimal128(10, 2), decoded.schema.fields[13].type)
    assert_equal(SQLQL::Adapters::Arrow::Types::UTF8, decoded.schema.fields[14].type)
    assert_equal({ "sqlql.pg_type" => "numeric" }, decoded.schema.fields[14].metadata)
    assert_equal({ "sqlql.pg_type" => "uuid" }, decoded.schema.fields[15].metadata)
    assert_equal({ "sqlql.pg_type" => "jsonb" }, decoded.schema.fields[16].metadata)
  end

  def test_empty_zero_row_result_preserves_schema_in_stream_and_file
    cols = [
      SQLQL::Core::TabularColumn.new(name: "id", pg_type: "bigint"),
      SQLQL::Core::TabularColumn.new(name: "created_at", pg_type: "timestamptz")
    ]
    empty = SQLQL::Core::TabularResult.new(columns: cols, column_values: [[], []], row_count: 0)

    [
      SQLQL::Adapters::Arrow.decode_stream(SQLQL::Adapters::Arrow.encode_stream(empty)),
      SQLQL::Adapters::Arrow.decode_file(SQLQL::Adapters::Arrow.encode_file(empty))
    ].each do |decoded|
      assert_equal(0, decoded.row_count)
      assert_equal(0, decoded.batches.length)
      assert_equal(%w[id created_at], decoded.schema.field_names)
      assert_equal(SQLQL::Adapters::Arrow::Types::INT64, decoded.schema.fields[0].type)
      assert_equal(SQLQL::Adapters::Arrow::Types::TIMESTAMP_US_UTC, decoded.schema.fields[1].type)
    end
  end

  def test_large_bitmap_spanning_multiple_bytes_for_non_null_and_nullable_columns
    n = 130
    bools = Array.new(n) { |i| i % 3 == 0 }
    nullable_ints = Array.new(n) { |i| i % 7 == 0 ? nil : i * 10 }
    non_null_ints = Array.new(n) { |i| i }

    tabular = SQLQL::Core::TabularResult.new(
      columns: [
        SQLQL::Core::TabularColumn.new(name: "flag", pg_type: "bool"),
        SQLQL::Core::TabularColumn.new(name: "maybe_n", pg_type: "int4"),
        SQLQL::Core::TabularColumn.new(name: "always_n", pg_type: "int8")
      ],
      column_values: [bools, nullable_ints, non_null_ints],
      row_count: n
    )

    decoded = SQLQL::Adapters::Arrow.decode_stream(SQLQL::Adapters::Arrow.encode_stream(tabular, batch_size: 50))
    assert_equal(3, decoded.batches.length)
    assert_equal(bools, decoded.column("flag"))
    assert_equal(nullable_ints, decoded.column("maybe_n"))
    assert_equal(non_null_ints, decoded.column("always_n"))
  end

  def test_value_inference_for_unknown_pg_type_from_ruby_hashes
    rows = [
      { "id" => 1, "score" => 9.5, "active" => true, "meta" => { "k" => "v" } },
      { "id" => 2, "score" => nil, "active" => false, "meta" => [1, 2] }
    ]
    tabular = SQLQL::Core::TabularResult.from_rows(rows)
    decoded = SQLQL::Adapters::Arrow.decode_stream(SQLQL::Adapters::Arrow.encode_stream(tabular))

    assert_equal(SQLQL::Adapters::Arrow::Types::INT64, decoded.schema.fields[0].type)
    assert_equal(SQLQL::Adapters::Arrow::Types::FLOAT64, decoded.schema.fields[1].type)
    assert_equal(SQLQL::Adapters::Arrow::Types::BOOL, decoded.schema.fields[2].type)
    assert_equal(SQLQL::Adapters::Arrow::Types::UTF8, decoded.schema.fields[3].type)
    assert_equal([1, 2], decoded.column("id"))
    assert_equal([9.5, nil], decoded.column("score"))
    assert_equal([true, false], decoded.column("active"))
    assert_equal(['{"k":"v"}', "[1,2]"], decoded.column("meta"))
  end

  def test_decoder_rejects_malformed_inputs
    assert_raise(SQLQL::Adapters::Arrow::DecodeError) { SQLQL::Adapters::Arrow.decode_stream("") }
    assert_raise(SQLQL::Adapters::Arrow::DecodeError) { SQLQL::Adapters::Arrow.decode_stream("BAD!") }
    assert_raise(SQLQL::Adapters::Arrow::DecodeError) { SQLQL::Adapters::Arrow.decode_file("NOTARROW1234567890") }
  end
end
