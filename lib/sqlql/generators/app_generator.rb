# frozen_string_literal: true

require "fileutils"

module SQLQL
  module Generators
    # Scaffolds a standalone SQLQL web application (`sqlql new <app_name>`).
    class AppGenerator
      def initialize(app_name:, target_dir: ".")
        unless /\A[a-zA-Z][a-zA-Z0-9_-]*\z/.match?(app_name.to_s)
          raise ArgumentError, "invalid app name: #{app_name}"
        end

        @app_name = app_name.to_s
        @root = File.expand_path(@app_name, target_dir)
      end

      def generate
        created = []
        files.each do |rel_path, content|
          full_path = File.join(@root, rel_path)
          FileUtils.mkdir_p(File.dirname(full_path))
          File.write(full_path, content)
          created << full_path
        end
        created
      end

      attr_reader :app_name

      def db_name
        @app_name.tr("-", "_").downcase
      end

      private

      def files
        {
          "Gemfile" => <<~RUBY,
            # frozen_string_literal: true

            source "https://rubygems.org"

            gem "sqlql"
            gem "pg", "~> 1.5"
            gem "pg_query", "~> 6.0"
            gem "puma", ">= 6.4"
            gem "rack", "~> 3.0"
          RUBY
          "compose.yml" => <<~YAML,
            services:
              db:
                image: postgres:18
                environment:
                  POSTGRES_DB: #{db_name}
                  POSTGRES_USER: sqlql_migrator
                  POSTGRES_PASSWORD: sqlql_dev_password
                ports:
                  - "5432:5432"
                volumes:
                  - ./db/init:/docker-entrypoint-initdb.d:ro
          YAML
          "db/init/00_roles.sql" => <<~SQL,
            -- SQLQL 4-role separation (compatible with vanilla PG and RDS/Cloud SQL role patterns)
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sqlql_writer') THEN
                CREATE ROLE sqlql_writer NOLOGIN;
              END IF;
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sqlql_reader') THEN
                CREATE ROLE sqlql_reader LOGIN PASSWORD 'sqlql_reader_dev';
              END IF;
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sqlql_app') THEN
                CREATE ROLE sqlql_app LOGIN PASSWORD 'sqlql_app_dev' IN ROLE sqlql_reader;
              END IF;
            END $$;

            CREATE SCHEMA IF NOT EXISTS app;
            GRANT USAGE ON SCHEMA public, app TO sqlql_reader, sqlql_app, sqlql_writer;
          SQL
          "db/migrations/202612090001_create_posts.sql" => <<~SQL,
            CREATE TABLE IF NOT EXISTS public.posts (
              id bigserial PRIMARY KEY,
              user_id bigint NOT NULL,
              title text NOT NULL,
              is_public boolean NOT NULL DEFAULT true,
              created_at timestamptz NOT NULL DEFAULT NOW()
            );

            GRANT SELECT ON public.posts TO sqlql_reader;
            GRANT SELECT, INSERT, UPDATE, DELETE ON public.posts TO sqlql_writer;
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sqlql_writer;
          SQL
          "db/commands/create_post.rb" => <<~RUBY,
            # frozen_string_literal: true

            module Commands
              def self.create_post
                SQLQL::Core::CommandDSL.define(:create_post) do |c|
                  c.description "Create a new post"
                  c.schema "app"
                  c.language :sql
                  c.allowed_roles %w[member admin]

                  title = c.arg :title, :text, description: "Post title"
                  is_public = c.arg :is_public, :boolean, required: false
                  user_id = c.ctx :user_id, :bigint

                  c.returns :jsonb
                  c.insert_into :posts do |i|
                    i.values({
                      user_id: user_id,
                      title: title,
                      is_public: "COALESCE(\#{is_public}, true)"
                    })
                    i.returning "jsonb_build_object('id', id, 'title', title)"
                  end
                end
              end
            end

            Commands.create_post
          RUBY
          "app.rb" => <<~RUBY,
            # frozen_string_literal: true

            require "sqlql"
            require "sqlql/adapters/pg_query/parser"
            require "sqlql/adapters/pg/executor"
            require "sqlql/adapters/rack/app"
            require "sqlql/adapters/mcp/server"
            require_relative "db/commands/create_post"

            LABEL_POLICY = SQLQL::Core::LabelPolicy.new(
              roles: {
                anonymous: :public,
                member: :internal,
                admin: :pii
              }
            )

            SCHEMA = SQLQL::Core::Schema.new(
              tables: [
                SQLQL::Core::TableConfig.new(
                  name: :posts,
                  columns: [
                    SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
                    SQLQL::Core::ColumnSpec.new(name: :user_id, label: :public, type: "bigint"),
                    SQLQL::Core::ColumnSpec.new(name: :title, label: :public, type: "text"),
                    SQLQL::Core::ColumnSpec.new(name: :is_public, label: :public, type: "boolean"),
                    SQLQL::Core::ColumnSpec.new(name: :created_at, label: :public, type: "timestamptz")
                  ],
                  policy: ->(ctx, q) { "is_public = true OR user_id = \#{q.literal(ctx[:user_id])}" }
                )
              ],
              label_policy: LABEL_POLICY
            )

            COMMANDS = SQLQL::Core::CommandRegistry.new(
              commands: [
                Commands.create_post.to_command_spec
              ]
            )

            EXECUTOR = SQLQL::Adapters::Pg::Executor.new(
              read_url: ENV.fetch("SQLQL_READ_URL", ENV.fetch("DATABASE_URL", "postgres://sqlql_reader:sqlql_reader_dev@localhost:5432/#{db_name}")),
              write_url: ENV.fetch("SQLQL_WRITE_URL", ENV.fetch("DATABASE_URL", "postgres://sqlql_app:sqlql_app_dev@localhost:5432/#{db_name}")),
              capture_write_lsn: true
            )

            ENGINE = SQLQL::Core::Engine.new(
              schema: SCHEMA,
              parser: SQLQL::Adapters::PgQuery::Parser.new,
              executor: EXECUTOR,
              command_registry: COMMANDS
            )

            LIVE_MANAGER = SQLQL::Core::LiveQueryManager.new(engine: ENGINE)

            # Opt-in development bearer token authenticator.
            # Replace with SQLQL::Adapters::Auth::OIDCVerifier in production.
            DEV_TOKEN = ENV["SQLQL_DEV_TOKEN"]
            AUTHENTICATOR = if DEV_TOKEN && !DEV_TOKEN.empty?
              lambda do |token|
                next nil unless token == DEV_TOKEN

                SQLQL::Core::Principal.new(
                  actor: "dev-user-1",
                  role: "member",
                  context: { user_id: 1 },
                  auth_method: :dev_bearer
                )
              end
            end

            APP = SQLQL::Adapters::Rack::App.new(
              engine: ENGINE,
              authenticator: AUTHENTICATOR,
              allow_anonymous: true,
              default_role: "anonymous",
              live_query_manager: LIVE_MANAGER,
              executor: EXECUTOR
            )
          RUBY
          "config.ru" => <<~RUBY
            # frozen_string_literal: true

            require_relative "app"
            run APP
          RUBY
        }
      end
    end
  end
end
