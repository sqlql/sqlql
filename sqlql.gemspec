# frozen_string_literal: true

require_relative "lib/sqlql/version"

Gem::Specification.new do |spec|
  spec.name = "sqlql"
  spec.version = SQLQL::VERSION
  spec.authors = ["Shinta Koyanagi"]
  spec.email = ["yancya@upec.jp"]

  spec.summary = "PostgreSQL-native CQRS + Reactive + AI-ready Web Application Framework"
  spec.description = "SQLQL uses SQL itself as an AST-validated, CTE-sandboxed API query language with stored-procedure CQRS, PostgreSQL CDC (EMIT CHANGES), and AI agent MCP/audit support."
  spec.homepage = "https://github.com/sqlql/sqlql"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.3.0"

  spec.metadata["source_code_uri"] = "https://github.com/sqlql/sqlql"
  spec.metadata["changelog_uri"] = "https://github.com/sqlql/sqlql/blob/main/CHANGELOG.md"
  spec.metadata["bug_tracker_uri"] = "https://github.com/sqlql/sqlql/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = (
    Dir.glob("{exe,lib,terraform}/**/*") +
    Dir.glob("docs/*.md") +
    %w[README.md CHANGELOG.md LICENSE.txt]
  ).select { |f| File.file?(f) && !f.end_with?(".keep") }.sort

  spec.bindir = "exe"
  spec.executables = ["sqlql"]
  spec.require_paths = ["lib"]
end
