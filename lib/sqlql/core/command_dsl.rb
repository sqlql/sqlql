# frozen_string_literal: true

require_relative "quoting"
require_relative "command"

module SQLQL
  module Core
    # Spinelable block-argument DSL for defining PostgreSQL SECURITY DEFINER
    # stored procedures alongside their runtime CommandSpec & MCP parameter schema.
    module CommandDSL
      def self.define(name, &block)
        builder = CommandBuilder.new(name: name)
        block.call(builder) unless block.nil?
        builder.compile
      end

      def self.valid_identifier?(value)
        str = value.to_s
        return false if str.empty?

        first = str[0]
        return false unless alpha_or_underscore?(first)

        str.each_char do |ch|
          return false unless alpha_or_underscore?(ch) || (ch >= "0" && ch <= "9")
        end
        true
      end

      def self.validate_identifier!(value, label)
        unless valid_identifier?(value)
          raise ArgumentError, "invalid #{label}: #{value}"
        end
      end

      def self.validate_pg_type!(pg_type)
        str = pg_type.to_s.strip
        raise ArgumentError, "pg_type must not be empty" if str.empty?

        str.each_char do |ch|
          ok = alpha_or_underscore?(ch) ||
               (ch >= "0" && ch <= "9") ||
               ch == " " || ch == "[" || ch == "]" ||
               ch == "(" || ch == ")" || ch == ","
          unless ok
            raise ArgumentError, "invalid PostgreSQL type: #{pg_type}"
          end
        end
        str
      end

      def self.validate_errcode!(errcode)
        str = errcode.to_s
        unless str.length == 5
          raise ArgumentError, "invalid SQLSTATE errcode: #{errcode}"
        end

        str.each_char do |ch|
          ok = (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9")
          unless ok
            raise ArgumentError, "invalid SQLSTATE errcode: #{errcode}"
          end
        end
        str
      end

      def self.pg_type_to_arg_type(pg_type)
        normalized = pg_type.to_s.strip.downcase
        return :array if normalized.end_with?("[]")

        base = normalized.split("(").first.strip
        case base
        when "bigint", "int8", "integer", "int", "int4", "smallint", "int2"
          :integer
        when "double precision", "float8", "real", "float4", "numeric", "decimal"
          :number
        when "boolean", "bool"
          :boolean
        when "json", "jsonb"
          :object
        else
          :string
        end
      end

      def self.alpha_or_underscore?(ch)
        (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch == "_"
      end

      class ParamRef
        attr_reader :name, :sql_name, :pg_type, :description

        def initialize(name:, sql_name:, pg_type:, required: true, description: nil, context: false)
          @name = name.to_s
          @sql_name = sql_name.to_s
          @pg_type = pg_type.to_s
          @required = required
          @description = description
          @context = context
        end

        def required?
          @required
        end

        def context?
          @context
        end

        def to_s
          @sql_name
        end
      end

      class VarRef
        attr_reader :name, :sql_name, :pg_type, :default_expr

        def initialize(name:, sql_name:, pg_type:, default_expr: nil)
          @name = name.to_s
          @sql_name = sql_name.to_s
          @pg_type = pg_type.to_s
          @default_expr = default_expr
        end

        def to_s
          @sql_name
        end
      end

      class UpdateBuilder
        def initialize(table:, schema: "public")
          CommandDSL.validate_identifier!(table, "table")
          CommandDSL.validate_identifier!(schema, "schema") unless schema.nil?
          @schema = schema.nil? ? nil : schema.to_s
          @table = table.to_s
          @assignments = []
          @where_clause = nil
          @returning_clause = nil
          @returning_into = nil
        end

        def set(col_or_hash, expr = nil)
          if col_or_hash.is_a?(Hash)
            col_or_hash.each do |col, val|
              CommandDSL.validate_identifier!(col, "column")
              @assignments << "#{col} = #{val}"
            end
          else
            CommandDSL.validate_identifier!(col_or_hash, "column")
            @assignments << "#{col_or_hash} = #{expr}"
          end
          self
        end

        def where(condition)
          @where_clause = condition.to_s
          self
        end

        def returning(expr, into: nil)
          @returning_clause = expr.to_s
          @returning_into = into.nil? ? nil : into.to_s
          self
        end

        def returning_into(expr, var_ref)
          returning(expr, into: var_ref)
        end

        def to_sql
          raise ArgumentError, "update requires at least one set assignment" if @assignments.empty?

          target = @schema.nil? ? "\"#{@table}\"" : "\"#{@schema}\".\"#{@table}\""
          sql = +"UPDATE #{target} SET #{@assignments.join(', ')}"
          sql << " WHERE #{@where_clause}" unless @where_clause.nil? || @where_clause.empty?
          unless @returning_clause.nil? || @returning_clause.empty?
            sql << " RETURNING #{@returning_clause}"
            sql << " INTO #{@returning_into}" unless @returning_into.nil? || @returning_into.empty?
          end
          sql << ";"
          sql
        end
      end

      class InsertBuilder
        def initialize(table:, schema: "public")
          CommandDSL.validate_identifier!(table, "table")
          CommandDSL.validate_identifier!(schema, "schema") unless schema.nil?
          @schema = schema.nil? ? nil : schema.to_s
          @table = table.to_s
          @columns = []
          @exprs = []
          @on_conflict_clause = nil
          @returning_clause = nil
          @returning_into = nil
        end

        def values(hash)
          hash.each do |col, val|
            CommandDSL.validate_identifier!(col, "column")
            @columns << col.to_s
            @exprs << val.to_s
          end
          self
        end

        def on_conflict(clause)
          @on_conflict_clause = clause.to_s
          self
        end

        def returning(expr, into: nil)
          @returning_clause = expr.to_s
          @returning_into = into.nil? ? nil : into.to_s
          self
        end

        def returning_into(expr, var_ref)
          returning(expr, into: var_ref)
        end

        def to_sql
          raise ArgumentError, "insert_into requires at least one value" if @columns.empty?

          target = @schema.nil? ? "\"#{@table}\"" : "\"#{@schema}\".\"#{@table}\""
          sql = +"INSERT INTO #{target} (#{@columns.join(', ')}) VALUES (#{@exprs.join(', ')})"
          sql << " ON CONFLICT #{@on_conflict_clause}" unless @on_conflict_clause.nil? || @on_conflict_clause.empty?
          unless @returning_clause.nil? || @returning_clause.empty?
            sql << " RETURNING #{@returning_clause}"
            sql << " INTO #{@returning_into}" unless @returning_into.nil? || @returning_into.empty?
          end
          sql << ";"
          sql
        end
      end

      class DeleteBuilder
        def initialize(table:, schema: "public")
          CommandDSL.validate_identifier!(table, "table")
          CommandDSL.validate_identifier!(schema, "schema") unless schema.nil?
          @schema = schema.nil? ? nil : schema.to_s
          @table = table.to_s
          @where_clause = nil
          @returning_clause = nil
          @returning_into = nil
        end

        def where(condition)
          @where_clause = condition.to_s
          self
        end

        def returning(expr, into: nil)
          @returning_clause = expr.to_s
          @returning_into = into.nil? ? nil : into.to_s
          self
        end

        def returning_into(expr, var_ref)
          returning(expr, into: var_ref)
        end

        def to_sql
          target = @schema.nil? ? "\"#{@table}\"" : "\"#{@schema}\".\"#{@table}\""
          sql = +"DELETE FROM #{target}"
          sql << " WHERE #{@where_clause}" unless @where_clause.nil? || @where_clause.empty?
          unless @returning_clause.nil? || @returning_clause.empty?
            sql << " RETURNING #{@returning_clause}"
            sql << " INTO #{@returning_into}" unless @returning_into.nil? || @returning_into.empty?
          end
          sql << ";"
          sql
        end
      end

      class CompiledCommand
        attr_reader :name, :schema, :function_name, :description,
                    :args, :context_args, :vars, :statements,
                    :returns, :language, :allowed_roles

        def initialize(
          name:,
          schema:,
          function_name:,
          description:,
          args:,
          context_args:,
          vars:,
          statements:,
          returns:,
          language:,
          allowed_roles:,
          requires_confirmation:,
          preview_builder:
        )
          @name = name
          @schema = schema
          @function_name = function_name
          @description = description
          @args = args
          @context_args = context_args
          @vars = vars
          @statements = statements
          @returns = returns
          @language = language
          @allowed_roles = allowed_roles
          @requires_confirmation = requires_confirmation
          @preview_builder = preview_builder
        end

        def requires_confirmation?
          @requires_confirmation
        end

        def all_params
          @args + @context_args
        end

        def signature
          types = all_params.map { |p| p.pg_type }.join(", ")
          "\"#{@schema}\".\"#{@function_name}\"(#{types})"
        end

        def to_drop_sql
          "DROP FUNCTION IF EXISTS #{signature};"
        end

        def to_sql(owner: nil, app_role: "sqlql_app")
          CommandDSL.validate_identifier!(owner, "owner") unless owner.nil?
          CommandDSL.validate_identifier!(app_role, "app_role") unless app_role.nil?

          param_defs = all_params.map do |p|
            base = "  #{p.sql_name} #{p.pg_type}"
            if !p.required? || p.context?
              "#{base} DEFAULT NULL"
            else
              base
            end
          end

          lines = []
          if param_defs.empty?
            lines << "CREATE OR REPLACE FUNCTION \"#{@schema}\".\"#{@function_name}\"()"
          else
            lines << "CREATE OR REPLACE FUNCTION \"#{@schema}\".\"#{@function_name}\"("
            lines << param_defs.join(",\n")
            lines << ")"
          end
          lines << "RETURNS #{@returns}"
          lines << "LANGUAGE #{@language}"
          lines << "SECURITY DEFINER"
          lines << "SET search_path = pg_catalog, #{@schema}"
          lines << "AS $sqlql$"

          if @language == "sql"
            @statements.each do |stmt|
              lines << "  #{stmt}"
            end
          else
            unless @vars.empty?
              lines << "DECLARE"
              @vars.each do |v|
                if v.default_expr.nil?
                  lines << "  #{v.sql_name} #{v.pg_type};"
                else
                  lines << "  #{v.sql_name} #{v.pg_type} := #{v.default_expr};"
                end
              end
            end
            lines << "BEGIN"
            @statements.each do |stmt|
              stmt.split("\n").each do |sline|
                lines << "  #{sline}"
              end
            end
            lines << "END;"
          end

          lines << "$sqlql$;"
          lines << ""
          unless owner.nil?
            lines << "ALTER FUNCTION #{signature} OWNER TO #{owner};"
          end
          lines << "REVOKE ALL ON FUNCTION #{signature} FROM PUBLIC;"
          unless app_role.nil?
            lines << "GRANT EXECUTE ON FUNCTION #{signature} TO #{app_role};"
          end

          lines.join("\n")
        end

        def to_command_spec(executor: nil)
          arg_specs = @args.map do |p|
            ArgSpec.new(
              name: p.name,
              type: CommandDSL.pg_type_to_arg_type(p.pg_type),
              required: p.required?,
              description: p.description
            )
          end

          handler = StoredProcCommand.new(
            schema: @schema,
            function_name: @function_name,
            executor: executor,
            arg_names: @args.map { |p| p.name },
            context_arg_names: @context_args.map { |p| p.name }
          )

          CommandSpec.new(
            name: @name,
            description: @description,
            args: arg_specs,
            allowed_roles: @allowed_roles,
            requires_confirmation: @requires_confirmation,
            preview_builder: @preview_builder,
            handler: handler
          )
        end
      end

      class CommandBuilder
        def initialize(name:)
          CommandDSL.validate_identifier!(name, "command name")
          @name = name.to_s
          @schema = "public"
          @table_schema = "public"
          @function_name = "cmd_#{@name}"
          @description = ""
          @allowed_roles = nil
          @requires_confirmation = false
          @preview_builder = nil
          @returns = "jsonb"
          @language = "plpgsql"
          @args = []
          @context_args = []
          @vars = []
          @statements = []
        end

        def description(text)
          @description = text.to_s
        end

        def schema(name)
          CommandDSL.validate_identifier!(name, "schema")
          @schema = name.to_s
        end

        def table_schema(name)
          CommandDSL.validate_identifier!(name, "table_schema")
          @table_schema = name.to_s
        end

        def function_name(name)
          CommandDSL.validate_identifier!(name, "function_name")
          @function_name = name.to_s
        end

        def allowed_roles(roles)
          @allowed_roles = roles.map { |r| r.to_s }
        end

        def requires_confirmation(flag = true)
          @requires_confirmation = flag
        end

        def preview_builder(callable = nil, &block)
          @preview_builder = callable || block
        end

        def returns(pg_type)
          @returns = CommandDSL.validate_pg_type!(pg_type)
        end

        def language(lang)
          lang_str = lang.to_s.downcase
          unless lang_str == "plpgsql" || lang_str == "sql"
            raise ArgumentError, "unsupported language: #{lang}"
          end

          @language = lang_str
        end

        def arg(name, pg_type, required: true, description: nil)
          CommandDSL.validate_identifier!(name, "arg name")
          validated_type = CommandDSL.validate_pg_type!(pg_type)
          ref = ParamRef.new(
            name: name,
            sql_name: "p_#{name}",
            pg_type: validated_type,
            required: required,
            description: description,
            context: false
          )
          @args << ref
          ref
        end

        def ctx(name, pg_type, description: nil)
          CommandDSL.validate_identifier!(name, "context arg name")
          validated_type = CommandDSL.validate_pg_type!(pg_type)
          ref = ParamRef.new(
            name: name,
            sql_name: "p_ctx_#{name}",
            pg_type: validated_type,
            required: false,
            description: description,
            context: true
          )
          @context_args << ref
          ref
        end

        def var(name, pg_type, default_expr: nil)
          CommandDSL.validate_identifier!(name, "var name")
          validated_type = CommandDSL.validate_pg_type!(pg_type)
          ref = VarRef.new(
            name: name,
            sql_name: "v_#{name}",
            pg_type: validated_type,
            default_expr: default_expr
          )
          @vars << ref
          ref
        end

        def lit(value)
          Quoting.literal(value)
        end

        def select_into(var_ref, query_sql)
          clean = query_sql.to_s.strip
          if clean.end_with?(";")
            clean = clean[0, clean.length - 1]
          end
          upper = clean.upcase
          from_idx = upper.index(" FROM ")
          if from_idx.nil?
            @statements << "#{clean} INTO #{var_ref};"
          else
            head = clean[0, from_idx]
            tail = clean[from_idx, clean.length - from_idx]
            @statements << "#{head} INTO #{var_ref}#{tail};"
          end
        end

        def guard(condition_sql, error:, errcode: "P0001")
          validated_code = CommandDSL.validate_errcode!(errcode)
          quoted_err = Quoting.literal(error.to_s)
          @statements << "IF NOT (#{condition_sql}) THEN\n  RAISE EXCEPTION #{quoted_err} USING ERRCODE = '#{validated_code}';\nEND IF;"
        end

        def update(table, schema: nil, &block)
          builder = UpdateBuilder.new(table: table, schema: schema || @table_schema)
          block.call(builder)
          @statements << builder.to_sql
        end

        def insert_into(table, schema: nil, &block)
          builder = InsertBuilder.new(table: table, schema: schema || @table_schema)
          block.call(builder)
          @statements << builder.to_sql
        end

        def delete_from(table, schema: nil, &block)
          builder = DeleteBuilder.new(table: table, schema: schema || @table_schema)
          block.call(builder)
          @statements << builder.to_sql
        end

        def sql(raw_sql)
          clean = raw_sql.to_s.strip
          clean = "#{clean};" unless clean.end_with?(";")
          @statements << clean
        end

        def plpgsql(raw_stmt)
          sql(raw_stmt)
        end

        def return_expr(expr)
          @statements << "RETURN #{expr};"
        end

        def return_query(query_sql)
          clean = query_sql.to_s.strip
          clean = "#{clean};" unless clean.end_with?(";")
          @statements << "RETURN QUERY #{clean}"
        end

        def compile
          CompiledCommand.new(
            name: @name,
            schema: @schema,
            function_name: @function_name,
            description: @description,
            args: @args,
            context_args: @context_args,
            vars: @vars,
            statements: @statements,
            returns: @returns,
            language: @language,
            allowed_roles: @allowed_roles,
            requires_confirmation: @requires_confirmation,
            preview_builder: @preview_builder
          )
        end
      end
    end
  end
end
