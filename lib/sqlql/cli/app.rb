# frozen_string_literal: true

require "optparse"
require_relative "../version"
require_relative "../core"
require_relative "spinelable_linter"
require_relative "../generators/app_generator"
require_relative "../generators/deploy_generator"

module SQLQL
  module CLI
    # Unified CLI entrypoint for `sqlql`:
    #   sqlql version
    #   sqlql lint [files...]
    #   sqlql new <app_name> [--dir=...]
    #   sqlql g deploy --cloud=<aws|google_cloud|azure|cloudflare> [--cdc=...] [--db=...]
    #   sqlql db migrate [--dir=db/migrations] [--url=...] [--dry-run]
    #   sqlql db sync [--commands=db/commands] [--url=...] [--owner=...] [--app-role=...] [--prune] [--dry-run]
    class App
      def initialize(stdout: $stdout, stderr: $stderr, pg_connection_factory: nil)
        @stdout = stdout
        @stderr = stderr
        @pg_connection_factory = pg_connection_factory
      end

      def run(argv)
        args = argv.dup
        command = args.shift

        case command
        when "version", "-v", "--version"
          @stdout.puts("sqlql #{SQLQL::VERSION}")
          0
        when "lint"
          run_lint(args)
        when "new"
          run_new(args)
        when "g", "generate"
          run_generate(args)
        when "db"
          run_db(args)
        when nil, "-h", "--help", "help"
          @stdout.puts(usage)
          0
        else
          @stderr.puts("Unknown command: #{command}")
          @stdout.puts(usage)
          1
        end
      rescue OptionParser::ParseError, ArgumentError => e
        @stderr.puts("Error: #{e.message}")
        1
      end

      private

      def run_lint(args)
        core_boundary = :auto
        parser = OptionParser.new do |opts|
          opts.on("--[no-]core-boundary", "Enforce Spinelable/CoreBoundary external require checks") do |v|
            core_boundary = v
          end
        end
        rest = parser.parse(args)
        targets = rest.empty? ? Dir.glob("lib/sqlql/core/**/*.rb").sort : rest
        linter = SpinelableLinter.new
        report = linter.lint_files(targets, check_external_requires: core_boundary)
        if report.violations.empty?
          @stdout.puts("Spinelable lint passed (#{targets.length} files checked).")
          0
        else
          report.violations.each do |v|
            @stdout.puts("#{v.path}:#{v.line}: [#{v.severity}] #{v.rule} - #{v.message}")
          end
          report.failed? ? 1 : 0
        end
      end

      def run_new(args)
        target_dir = "."
        parser = OptionParser.new do |opts|
          opts.on("--dir=DIR", "Parent directory") { |v| target_dir = v }
        end
        rest = parser.parse(args)
        app_name = rest.shift
        raise ArgumentError, "app name is required (usage: sqlql new <app_name>)" if app_name.nil? || app_name.empty?

        generator = Generators::AppGenerator.new(app_name: app_name, target_dir: target_dir)
        files = generator.generate
        files.each { |f| @stdout.puts("create  #{f}") }
        @stdout.puts("")
        @stdout.puts("Next steps:")
        @stdout.puts("  cd #{generator.app_name}")
        @stdout.puts("  bundle install")
        @stdout.puts("  docker compose up -d")
        @stdout.puts("  sqlql db migrate --url=\"postgres://sqlql_migrator:sqlql_dev_password@localhost:5432/#{generator.db_name}\" --dump-schema=db/schema.sql")
        @stdout.puts("  sqlql db sync --url=\"postgres://sqlql_migrator:sqlql_dev_password@localhost:5432/#{generator.db_name}\" --owner=sqlql_writer --app-role=sqlql_app")
        @stdout.puts("  SQLQL_DEV_TOKEN=dev-secret bundle exec puma")
        0
      end

      def run_generate(args)
        sub = args.shift
        unless sub == "deploy"
          raise ArgumentError, "unknown generator '#{sub}' (available: deploy)"
        end

        cloud = nil
        cdc = "pg_notify"
        db = nil
        app_name = "sqlql-app"
        target_dir = "."

        parser = OptionParser.new do |opts|
          opts.on("--cloud=CLOUD", "Target cloud (aws, google_cloud, azure, cloudflare)") { |v| cloud = v }
          opts.on("--cdc=MODE", "CDC mode (pg_notify, pg_logical)") { |v| cdc = v }
          opts.on("--db=PROVIDER", "External PG provider (for cloudflare)") { |v| db = v }
          opts.on("--app-name=NAME", "App name") { |v| app_name = v }
          opts.on("--dir=DIR", "Target project root") { |v| target_dir = v }
        end
        parser.parse!(args)
        raise ArgumentError, "--cloud is required (aws, google_cloud, azure, cloudflare)" if cloud.nil?

        files = Generators::DeployGenerator.new(
          cloud: cloud,
          app_name: app_name,
          cdc: cdc,
          db: db,
          target_dir: target_dir
        ).generate
        files.each { |f| @stdout.puts("create  #{f}") }
        0
      end

      def run_db(args)
        sub = args.shift
        case sub
        when "migrate"
          run_db_migrate(args)
        when "sync"
          run_db_sync(args)
        else
          raise ArgumentError, "unknown db subcommand '#{sub}' (available: migrate, sync)"
        end
      end

      def run_db_migrate(args)
        require_relative "../adapters/pg/migrator"

        dir = "db/migrations"
        url = ENV["SQLQL_WRITE_URL"] || ENV["DATABASE_URL"]
        dry_run = false
        dump_path = nil

        parser = OptionParser.new do |opts|
          opts.on("--dir=DIR", "Migrations directory") { |v| dir = v }
          opts.on("--url=URL", "PostgreSQL connection URL") { |v| url = v }
          opts.on("--dry-run", "Show pending migrations without applying") { dry_run = true }
          opts.on("--dump-schema=PATH", "Dump schema.sql after migrating") { |v| dump_path = v }
        end
        parser.parse!(args)

        conn = connect_pg(url)
        migrator = Adapters::Pg::Migrator.new(connection: conn, migrations_dir: dir)
        result = migrator.migrate(dry_run: dry_run)

        if result.applied.empty?
          @stdout.puts("No pending migrations.")
        else
          prefix = dry_run ? "[dry-run] " : ""
          result.applied.each do |m|
            @stdout.puts("#{prefix}applied #{m.filename}")
          end
        end

        if !dry_run && !dump_path.nil?
          migrator.dump_schema(output_path: dump_path, database_url: url)
          @stdout.puts("dumped schema to #{dump_path}")
        end
        0
      ensure
        conn&.close if @pg_connection_factory.nil? && defined?(conn) && conn.respond_to?(:close)
      end

      def run_db_sync(args)
        require_relative "../adapters/pg/command_syncer"

        commands_dir = "db/commands"
        url = ENV["SQLQL_WRITE_URL"] || ENV["DATABASE_URL"]
        owner = nil
        app_role = "sqlql_app"
        prune = false
        allow_empty_prune = false
        dry_run = false

        parser = OptionParser.new do |opts|
          opts.on("--commands=DIR", "Commands directory") { |v| commands_dir = v }
          opts.on("--url=URL", "PostgreSQL connection URL") { |v| url = v }
          opts.on("--owner=ROLE", "SECURITY DEFINER function owner role") { |v| owner = v }
          opts.on("--app-role=ROLE", "Role granted EXECUTE") { |v| app_role = v }
          opts.on("--prune", "Drop stale managed function signatures") { prune = true }
          opts.on("--allow-empty-prune", "Allow pruning all managed functions from an empty directory") { allow_empty_prune = true }
          opts.on("--dry-run", "Print sync plan without applying") { dry_run = true }
        end
        parser.parse!(args)

        compiled = load_compiled_commands(commands_dir)
        if prune && compiled.empty? && !allow_empty_prune
          raise ArgumentError, "no commands in #{commands_dir}; use --allow-empty-prune to prune all managed functions"
        end
        conn = connect_pg(url)
        syncer = Adapters::Pg::CommandSyncer.new(connection: conn, owner: owner, app_role: app_role)
        plan = syncer.sync(compiled, prune: prune, dry_run: dry_run)

        prefix = dry_run ? "[dry-run] " : ""
        plan.applied_signatures.each { |sig| @stdout.puts("#{prefix}synced  #{sig}") }
        plan.pruned_signatures.each { |sig| @stdout.puts("#{prefix}pruned  #{sig}") }
        0
      ensure
        conn&.close if @pg_connection_factory.nil? && defined?(conn) && conn.respond_to?(:close)
      end

      def load_compiled_commands(commands_dir)
        raise ArgumentError, "commands directory not found: #{commands_dir}" unless Dir.exist?(commands_dir)

        Dir.glob("*.rb", base: commands_dir).sort.filter_map do |name|
          path = File.join(commands_dir, name)
          res = eval(File.read(path), TOPLEVEL_BINDING, path) # rubocop:disable Security/Eval
          res.is_a?(Core::CommandDSL::CompiledCommand) ? res : nil
        end
      end

      def connect_pg(url)
        return @pg_connection_factory.call(url) unless @pg_connection_factory.nil?

        raise ArgumentError, "--url or DATABASE_URL is required" if url.nil? || url.empty?

        require "pg"
        ::PG.connect(url)
      end

      def usage
        <<~USAGE
          Usage: sqlql <command> [options]

          Commands:
            version                        Show SQLQL version
            lint [files...]                Run Spinelable static & boundary lint
            new <app_name>                 Scaffold a standalone SQLQL application
            g deploy --cloud=<provider>    Generate Terraform files (aws, google_cloud, azure, cloudflare)
            db migrate                     Apply forward-only PostgreSQL migrations
            db sync                        Sync CommandDSL SECURITY DEFINER stored procedures
        USAGE
      end
    end
  end
end
