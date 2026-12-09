# frozen_string_literal: true

require_relative "../test_helper"
require "stringio"
require "tmpdir"
require "sqlql/cli/app"

class GeneratorsAndCliTest < Test::Unit::TestCase
  def test_sqlql_new_scaffolds_standalone_app
    Dir.mktmpdir do |dir|
      out = StringIO.new
      err = StringIO.new
      code = SQLQL::CLI::App.new(stdout: out, stderr: err).run(["new", "my_blog", "--dir=#{dir}"])

      assert_equal(0, code)
      assert_empty(err.string)
      assert_true(File.exist?(File.join(dir, "my_blog", "compose.yml")))
      assert_true(File.exist?(File.join(dir, "my_blog", "db/init/00_roles.sql")))
      assert_true(File.exist?(File.join(dir, "my_blog", "db/migrations/202612090001_create_posts.sql")))
      assert_true(File.exist?(File.join(dir, "my_blog", "db/commands/create_post.rb")))
      assert_true(File.exist?(File.join(dir, "my_blog", "app.rb")))
      assert_true(File.exist?(File.join(dir, "my_blog", "config.ru")))

      gemfile = File.read(File.join(dir, "my_blog", "Gemfile"))
      assert_includes(gemfile, 'gem "puma", ">= 6.4"')

      assert_includes(out.string, "Next steps:")
      assert_includes(out.string, "cd my_blog")
      assert_includes(out.string, "sqlql db migrate")
      assert_includes(out.string, "sqlql db sync")
      assert_includes(out.string, "SQLQL_DEV_TOKEN=dev-secret bundle exec puma")

      roles_sql = File.read(File.join(dir, "my_blog", "db/init/00_roles.sql"))
      assert_includes(roles_sql, "GRANT USAGE ON SCHEMA public, app TO sqlql_reader, sqlql_app, sqlql_writer;")

      migration_sql = File.read(File.join(dir, "my_blog", "db/migrations/202612090001_create_posts.sql"))
      assert_includes(migration_sql, "GRANT SELECT, INSERT, UPDATE, DELETE ON public.posts TO sqlql_writer;")
      assert_includes(migration_sql, "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sqlql_writer;")

      create_post_rb = File.read(File.join(dir, "my_blog", "db/commands/create_post.rb"))
      assert_includes(create_post_rb, "c.language :sql")

      app_rb = File.read(File.join(dir, "my_blog", "app.rb"))
      assert_not_includes(app_rb, "eval(")
      assert_includes(app_rb, 'require_relative "db/commands/create_post"')
      assert_includes(app_rb, "capture_write_lsn: true")
      assert_includes(app_rb, "executor: EXECUTOR")
      assert_includes(app_rb, "authenticator: AUTHENTICATOR")
      assert_includes(app_rb, "SQLQL_DEV_TOKEN")

      # Generated app.rb and command must pass `sqlql lint` cleanly
      lint_out = StringIO.new
      lint_err = StringIO.new
      lint_code = SQLQL::CLI::App.new(stdout: lint_out, stderr: lint_err).run([
        "lint",
        File.join(dir, "my_blog", "app.rb"),
        File.join(dir, "my_blog", "db/commands/create_post.rb")
      ])
      assert_equal(0, lint_code, "#{lint_out.string}\n#{lint_err.string}")
      assert_includes(lint_out.string, "Spinelable lint passed")

      # Generated db/commands/create_post.rb must load cleanly in `sqlql db sync`
      fake_conn = Object.new
      fake_conn.define_singleton_method(:transaction) { |&b| b.call(self) }
      fake_conn.define_singleton_method(:exec) { |_sql| [] }
      fake_conn.define_singleton_method(:exec_params) { |_sql, _params| [] }

      sync_out = StringIO.new
      sync_code = SQLQL::CLI::App.new(stdout: sync_out, pg_connection_factory: ->(_u) { fake_conn }).run([
        "db", "sync",
        "--commands=#{File.join(dir, 'my_blog', 'db/commands')}",
        "--dry-run"
      ])
      assert_equal(0, sync_code)
      assert_includes(sync_out.string, '[dry-run] synced  "app"."cmd_create_post"(text, boolean, bigint)')
    end
  end

  def test_sqlql_g_deploy_generates_thin_root_terraform_for_all_clouds
    Dir.mktmpdir do |dir|
      %w[aws google_cloud azure cloudflare].each do |cloud|
        out = StringIO.new
        err = StringIO.new
        args = ["g", "deploy", "--cloud=#{cloud}", "--cdc=pg_logical", "--app-name=acme", "--dir=#{dir}"]
        args << "--db=rds" if cloud == "cloudflare"

        code = SQLQL::CLI::App.new(stdout: out, stderr: err).run(args)
        assert_equal(0, code, err.string)

        main_tf = File.read(File.join(dir, "infra", cloud, "main.tf"))
        assert_includes(main_tf, "github.com/sqlql/sqlql//terraform/#{cloud}")
        assert_includes(main_tf, 'cdc_mode')
        assert_includes(main_tf, '"pg_logical"')
        assert_includes(main_tf, 'external_db_provider = "rds"') if cloud == "cloudflare"
      end
    end
  end

  def test_sqlql_db_migrate_and_db_sync_cli_commands
    Dir.mktmpdir do |dir|
      mig_dir = File.join(dir, "migrations")
      cmd_dir = File.join(dir, "commands")
      FileUtils.mkdir_p(mig_dir)
      FileUtils.mkdir_p(cmd_dir)
      File.write(File.join(mig_dir, "202612090001_init.sql"), "CREATE TABLE t (id bigint);")
      File.write(
        File.join(cmd_dir, "ping.rb"),
        <<~RUBY
          SQLQL::Core::CommandDSL.define(:ping) do |c|
            c.schema "app"
            c.returns :text
            c.return_expr "'pong'"
          end
        RUBY
      )

      fake_conn = Object.new
      fake_conn.define_singleton_method(:transaction) { |&b| b.call(self) }
      fake_conn.define_singleton_method(:exec) { |_sql| [] }
      fake_conn.define_singleton_method(:exec_params) { |_sql, _params| [] }

      out1 = StringIO.new
      code1 = SQLQL::CLI::App.new(stdout: out1, pg_connection_factory: ->(_u) { fake_conn })
                             .run(["db", "migrate", "--dir=#{mig_dir}", "--dry-run"])
      assert_equal(0, code1)
      assert_includes(out1.string, "[dry-run] applied 202612090001_init.sql")

      out2 = StringIO.new
      code2 = SQLQL::CLI::App.new(stdout: out2, pg_connection_factory: ->(_u) { fake_conn })
                             .run(["db", "sync", "--commands=#{cmd_dir}", "--dry-run"])
      assert_equal(0, code2)
      assert_includes(out2.string, '[dry-run] synced  "app"."cmd_ping"()')
    end
  end
end
