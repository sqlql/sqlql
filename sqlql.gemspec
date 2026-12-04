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

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage

  spec.files = Dir.glob("{exe,lib,terraform,docs}/**/*") + %w[README.md LICENSE.txt]
  spec.bindir = "exe"
  spec.executables = ["sqlql"]
  spec.require_paths = ["lib"]
end
