# frozen_string_literal: true

require_relative "../test_helper"

class SpinelableLinterTest < Test::Unit::TestCase
  def setup
    @linter = SQLQL::CLI::SpinelableLinter.new
  end

  def test_clean_spinelable_code_passes
    source = <<~RUBY
      class Adder
        def initialize(base)
          @base = base
        end

        def add(x)
          @base + x
        end
      end
    RUBY

    report = @linter.lint_source(source)
    assert_false(report.failed?)
    assert_empty(report.violations)
  end

  def test_detects_metaprogramming_and_singleton_class
    source = <<~RUBY
      class Bad
        class << self
          def build(&block)
            instance_eval(&block)
          end
        end
      end
    RUBY

    report = @linter.lint_source(source)
    assert_true(report.failed?)
    rules = report.violations.map { |v| v.rule }
    assert_include(rules, "Spinelable/SingletonClass")
    assert_include(rules, "Spinelable/Metaprogramming")
  end

  def test_detects_struct_new_dynamic_splat_and_core_boundary
    source = <<~RUBY
      require "pg"
      Foo = Struct.new(:a, keyword_init: true)
      def call(opts)
        Foo.new(**opts)
      end
    RUBY

    report = @linter.lint_source(source)
    assert_true(report.failed?)
    rules = report.violations.map { |v| v.rule }
    assert_include(rules, "Spinelable/CoreBoundary")
    assert_include(rules, "Spinelable/StructNew")
    assert_include(rules, "Spinelable/DynamicKeywordSplat")
  end

  def test_warns_on_symbol_to_proc_without_failing
    source = <<~RUBY
      names = ["A", "B"].map(&:downcase)
    RUBY

    report = @linter.lint_source(source)
    assert_false(report.failed?)
    assert_equal(1, report.warning_count)
    assert_equal("Spinelable/SymbolToProc", report.violations.first.rule)
  end
end
