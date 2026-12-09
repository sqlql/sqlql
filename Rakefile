# frozen_string_literal: true

require "rake/testtask"

Rake::TestTask.new(:test) do |t|
  t.libs << "test"
  t.libs << "lib"
  t.test_files = FileList["test/**/*_test.rb"]
end

namespace :lint do
  desc "Check Spinelable rules and dependency boundaries for lib/sqlql/core"
  task :spinelable do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "sqlql/cli/spinelable_linter"

    files = Dir.glob(File.expand_path("lib/sqlql/core/**/*.rb", __dir__)).sort
    linter = SQLQL::CLI::SpinelableLinter.new
    report = linter.lint_files(files)

    if report.violations.empty?
      puts "Spinelable lint passed (#{files.length} files checked, 0 violations)."
    else
      report.violations.each do |v|
        puts "#{v.path}:#{v.line}: [#{v.severity}] #{v.rule} - #{v.message}"
      end
      abort "Spinelable lint failed with #{report.error_count} error(s)." if report.failed?
    end
  end

  desc "Verify lib/sqlql/core against real Spinel compiler via rubocop-spinelable"
  task :spinel do
    sh "bundle", "exec", "rubocop", "--only", "Spinelable/Refusal", "--cache", "false",
       "lib/sqlql/core", "script/spinel_core_entry.rb"
  end
end

task default: [:test, "lint:spinelable"]
