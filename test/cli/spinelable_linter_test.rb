# frozen_string_literal: true

require_relative "../test_helper"
require "fileutils"
require "stringio"
require "tmpdir"
require "sqlql/cli/app"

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

  def test_lint_files_auto_scopes_core_boundary_to_core_paths_and_supports_flag
    Dir.mktmpdir do |dir|
      app_file = File.join(dir, "app.rb")
      core_file = File.join(dir, "lib/sqlql/core/sample.rb")
      FileUtils.mkdir_p(File.dirname(core_file))

      File.write(app_file, "require \"sqlql\"\nX = 1\n")
      File.write(core_file, "require \"pg\"\nY = 2\n")

      # Auto mode allows require in user app.rb, but flags lib/sqlql/core/
      auto_app_report = @linter.lint_files([app_file])
      assert_false(auto_app_report.failed?)
      assert_empty(auto_app_report.violations)

      auto_core_report = @linter.lint_files([core_file])
      assert_true(auto_core_report.failed?)
      assert_equal(["Spinelable/CoreBoundary"], auto_core_report.violations.map { |v| v.rule })

      # CLI default auto mode passes user app.rb, fails with --core-boundary
      out1 = StringIO.new
      code1 = SQLQL::CLI::App.new(stdout: out1, stderr: StringIO.new).run(["lint", app_file])
      assert_equal(0, code1, out1.string)

      out2 = StringIO.new
      code2 = SQLQL::CLI::App.new(stdout: out2, stderr: StringIO.new).run(["lint", "--core-boundary", app_file])
      assert_equal(1, code2)
      assert_includes(out2.string, "Spinelable/CoreBoundary")

      out3 = StringIO.new
      code3 = SQLQL::CLI::App.new(stdout: out3, stderr: StringIO.new).run(["lint", "--no-core-boundary", core_file])
      assert_equal(0, code3, out3.string)
    end
  end
end
