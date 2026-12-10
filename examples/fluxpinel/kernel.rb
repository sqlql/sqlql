# frozen_string_literal: true

# AOT-compiled SQLQL kernel for Fluxpinel host builds.
#
# Spinel compiles this file together with the real `lib/sqlql/core/` into
# native C/machine code, while Fluxpinel's embedded interpreter runs dynamic
# Ruby DSLs (`dsl.rb`), user app definitions (`apps/*.rb`), and live console
# sessions inside the exact same binary and heap.

require "fluxpinel"
require_relative "../../lib/sqlql/core"

module SQLQLFlux
  # Exposes SQLQL::Core::Quoting.literal to Fluxpinel dynamic policy procs
  # as a regular compiled object (callable via --ext-class all).
  class QuotingProxy
    #: (untyped) -> String
    def literal(value)
      SQLQL::Core::Quoting.literal(value)
    end
  end

  # Bridges an arbitrary Fluxpinel Ruby proc (`policy { |ctx, q| ... }`)
  # into AOT-compiled SQLQL::Core::CTEBuilder.
  class FluxPolicyBridge
    def initialize(fn)
      @fn = fn
      @quoting = QuotingProxy.new
    end

    def call(context, _quoting)
      Fluxpinel.call(@fn, "call", [context, @quoting]).to_s
    end
  end

  # AOT-native row policy configured dynamically by the Fluxpinel DSL.
  # Zero interpreter overhead on the hot query path.
  class CompiledTenantPolicy
    def initialize(column, ctx_key)
      @column = column
      @ctx_key = ctx_key
    end

    def call(context, quoting)
      val = context[@ctx_key]
      val = context[@ctx_key.to_sym] if val.nil?
      "#{@column} = #{quoting.literal(val)}"
    end
  end

  class CompiledPublicOrOwnerPolicy
    def initialize(public_col, owner_col, ctx_key)
      @public_col = public_col
      @owner_col = owner_col
      @ctx_key = ctx_key
    end

    def call(context, quoting)
      val = context[@ctx_key]
      val = context[@ctx_key.to_sym] if val.nil?
      "#{@public_col} = true OR #{@owner_col} = #{quoting.literal(val)}"
    end
  end

  # Spinelable lightweight SQL SELECT/CTE parser producing real
  # SQLQL::Core::Parser::ParsedQuery AST nodes with zero C gem dependencies.
  class MiniSqlParser
    KEYWORDS = %w[
      SELECT FROM JOIN INNER LEFT RIGHT FULL CROSS ON WHERE GROUP ORDER BY
      LIMIT OFFSET HAVING UNION AS WITH RECURSIVE AND OR NOT IN IS NULL
      TRUE FALSE DISTINCT ASC DESC
    ].freeze

    def parse(sql)
      stripped = sql.to_s.strip
      raise SQLQL::Core::Parser::ParseError, "empty query" if stripped.empty?

      stmts = split_statements(stripped)
      if stmts.length > 1
        return SQLQL::Core::Parser::ParsedQuery.new(
          statement_count: stmts.length,
          root: SQLQL::Core::Parser::SelectNode.new(select: true)
        )
      end

      root = parse_query(stmts[0])
      SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    end

    private

    def split_statements(sql)
      parts = []
      current = +""
      in_quote = false
      i = 0
      len = sql.length
      while i < len
        ch = sql[i]
        if ch == "'"
          in_quote = !in_quote
          current << ch
        elsif ch == ";" && !in_quote
          trimmed = current.strip
          parts << trimmed unless trimmed.empty?
          current = +""
        else
          current << ch
        end
        i += 1
      end
      trimmed = current.strip
      parts << trimmed unless trimmed.empty?
      parts
    end

    def parse_query(stmt)
      s = stmt.strip
      up = s.upcase
      cte_defs = []
      recursive = false

      if up.start_with?("WITH ")
        rest = s[5, s.length - 5].lstrip
        if rest.upcase.start_with?("RECURSIVE ")
          recursive = true
          rest = rest[10, rest.length - 10].lstrip
        end
        rest, cte_defs = parse_ctes(rest)
        s = rest.strip
        up = s.upcase
      end

      unless up.start_with?("SELECT ")
        return SQLQL::Core::Parser::SelectNode.new(
          select: false,
          recursive_cte: recursive,
          cte_defs: cte_defs
        )
      end

      from_pos = find_top_level_keyword(s, "FROM")
      select_part = from_pos.nil? ? s[7, s.length - 7] : s[7, from_pos - 7]
      tail = from_pos.nil? ? "" : s[from_pos + 4, s.length - from_pos - 4]

      table_refs = []
      column_refs = []
      select_targets = []

      parse_select_list(select_part, select_targets, column_refs)
      parse_from_and_joins(tail, table_refs) unless tail.empty?
      parse_where_columns(tail, column_refs) unless tail.empty?

      SQLQL::Core::Parser::SelectNode.new(
        select: true,
        recursive_cte: recursive,
        cte_defs: cte_defs,
        table_refs: table_refs,
        column_refs: column_refs,
        select_targets: select_targets
      )
    end

    def parse_ctes(src)
      defs = []
      rest = src
      loop do
        as_pos = find_top_level_keyword(rest, "AS")
        break if as_pos.nil?

        cte_name = rest[0, as_pos].strip.tr('"', "")
        after_as = rest[as_pos + 2, rest.length - as_pos - 2].lstrip
        open_idx = after_as.index("(")
        break if open_idx.nil?

        close_idx = find_matching_paren(after_as, open_idx)
        break if close_idx.nil?

        inner_sql = after_as[open_idx + 1, close_idx - open_idx - 1].strip
        defs << SQLQL::Core::Parser::CteDef.new(name: cte_name, query: parse_query(inner_sql))

        after_paren = after_as[close_idx + 1, after_as.length - close_idx - 1].lstrip
        if after_paren.start_with?(",")
          rest = after_paren[1, after_paren.length - 1].lstrip
        else
          rest = after_paren
          break
        end
      end
      [rest, defs]
    end

    def find_matching_paren(str, open_idx)
      depth = 0
      in_quote = false
      i = open_idx
      len = str.length
      while i < len
        ch = str[i]
        if ch == "'"
          in_quote = !in_quote
        elsif !in_quote
          if ch == "("
            depth += 1
          elsif ch == ")"
            depth -= 1
            return i if depth == 0
          end
        end
        i += 1
      end
      nil
    end

    def find_top_level_keyword(str, kw)
      up = str.upcase
      klen = kw.length
      depth = 0
      in_quote = false
      i = 0
      len = str.length
      while i <= len - klen
        ch = str[i]
        if ch == "'"
          in_quote = !in_quote
        elsif !in_quote
          if ch == "("
            depth += 1
          elsif ch == ")"
            depth -= 1
          elsif depth == 0 && up[i, klen] == kw
            before_ok = (i == 0) || !ident_char?(up[i - 1])
            after_ok = (i + klen == len) || !ident_char?(up[i + klen])
            return i if before_ok && after_ok
          end
        end
        i += 1
      end
      nil
    end

    def ident_char?(ch)
      return false if ch.nil?

      (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch == "_"
    end

    def parse_select_list(part, targets, col_refs)
      items = split_top_level_commas(part)
      items.each do |raw|
        item = raw.strip
        next if item.empty?

        if item == "*"
          targets << SQLQL::Core::Parser::SelectTarget.new(kind: :star)
          next
        end

        alias_name = nil
        expr = item
        as_pos = find_top_level_keyword(item, "AS")
        unless as_pos.nil?
          expr = item[0, as_pos].strip
          alias_name = item[as_pos + 2, item.length - as_pos - 2].strip.tr('"', "")
        end

        if expr.end_with?(".*")
          tbl = expr[0, expr.length - 2].strip.tr('"', "")
          targets << SQLQL::Core::Parser::SelectTarget.new(kind: :star, table: tbl)
        elsif expr.include?("(")
          fname = expr.split("(")[0].strip.downcase
          targets << SQLQL::Core::Parser::SelectTarget.new(kind: :func, func_name: fname, alias_name: alias_name)
        elsif expr.include?(".")
          segs = expr.split(".")
          tbl = segs[0].strip.tr('"', "")
          col = segs[1].strip.tr('"', "")
          col_refs << SQLQL::Core::Parser::ColumnRef.new(table: tbl, column: col)
          targets << SQLQL::Core::Parser::SelectTarget.new(kind: :column, table: tbl, column: col, alias_name: alias_name)
        else
          col = expr.tr('"', "")
          col_refs << SQLQL::Core::Parser::ColumnRef.new(column: col)
          targets << SQLQL::Core::Parser::SelectTarget.new(kind: :column, column: col, alias_name: alias_name)
        end
      end
    end

    def parse_from_and_joins(tail, table_refs)
      stop_pos = nil
      %w[WHERE GROUP ORDER LIMIT HAVING].each do |kw|
        pos = find_top_level_keyword(tail, kw)
        if !pos.nil? && (stop_pos.nil? || pos < stop_pos)
          stop_pos = pos
        end
      end
      from_clause = stop_pos.nil? ? tail : tail[0, stop_pos]

      tokens = tokenize_simple(from_clause)
      idx = 0
      len = tokens.length
      expect_table = true
      while idx < len
        tok = tokens[idx]
        up = tok.upcase
        if up == "JOIN"
          expect_table = true
          idx += 1
          next
        elsif up == "INNER" || up == "LEFT" || up == "RIGHT" || up == "FULL" || up == "CROSS" || up == "OUTER"
          idx += 1
          next
        elsif up == "ON"
          expect_table = false
          idx += 1
          next
        elsif expect_table
          schema = nil
          tname = tok.tr('"', "")
          if tname.include?(".")
            segs = tname.split(".")
            schema = segs[0]
            tname = segs[1]
          end
          alias_name = nil
          if idx + 1 < len
            nxt = tokens[idx + 1]
            if nxt.upcase == "AS" && idx + 2 < len
              alias_name = tokens[idx + 2].tr('"', "")
              idx += 2
            elsif !KEYWORDS.include?(nxt.upcase) && nxt != ","
              alias_name = nxt.tr('"', "")
              idx += 1
            end
          end
          table_refs << SQLQL::Core::Parser::TableRef.new(name: tname, schema: schema, alias_name: alias_name)
          expect_table = false
        elsif tok == ","
          expect_table = true
        end
        idx += 1
      end
    end

    def parse_where_columns(tail, col_refs)
      wpos = find_top_level_keyword(tail, "WHERE")
      return if wpos.nil?

      after = tail[wpos + 5, tail.length - wpos - 5]
      stop_pos = nil
      %w[GROUP ORDER LIMIT HAVING].each do |kw|
        pos = find_top_level_keyword(after, kw)
        if !pos.nil? && (stop_pos.nil? || pos < stop_pos)
          stop_pos = pos
        end
      end
      where_clause = stop_pos.nil? ? after : after[0, stop_pos]
      tokens = tokenize_simple(where_clause)
      tokens.each do |tok|
        next if tok.start_with?("'")
        next if tok[0] >= "0" && tok[0] <= "9"
        next if KEYWORDS.include?(tok.upcase)

        if tok.include?(".")
          segs = tok.split(".")
          col_refs << SQLQL::Core::Parser::ColumnRef.new(table: segs[0].tr('"', ""), column: segs[1].tr('"', ""))
        elsif valid_ident?(tok)
          col_refs << SQLQL::Core::Parser::ColumnRef.new(column: tok)
        end
      end
    end

    def valid_ident?(s)
      return false if s.empty?

      c0 = s[0]
      return false unless (c0 >= "a" && c0 <= "z") || (c0 >= "A" && c0 <= "Z") || c0 == "_"

      i = 1
      while i < s.length
        return false unless ident_char?(s[i])

        i += 1
      end
      true
    end

    def tokenize_simple(str)
      tokens = []
      cur = +""
      in_quote = false
      i = 0
      len = str.length
      while i < len
        ch = str[i]
        if ch == "'"
          in_quote = !in_quote
          cur << ch
        elsif in_quote
          cur << ch
        elsif ch == " " || ch == "\t" || ch == "\n" || ch == "\r" || ch == "=" || ch == "<" || ch == ">" || ch == "(" || ch == ")"
          unless cur.empty?
            tokens << cur
            cur = +""
          end
        elsif ch == ","
          unless cur.empty?
            tokens << cur
            cur = +""
          end
          tokens << ","
        else
          cur << ch
        end
        i += 1
      end
      tokens << cur unless cur.empty?
      tokens
    end

    def split_top_level_commas(str)
      parts = []
      cur = +""
      depth = 0
      in_quote = false
      i = 0
      len = str.length
      while i < len
        ch = str[i]
        if ch == "'"
          in_quote = !in_quote
          cur << ch
        elsif !in_quote
          if ch == "("
            depth += 1
            cur << ch
          elsif ch == ")"
            depth -= 1
            cur << ch
          elsif ch == "," && depth == 0
            parts << cur
            cur = +""
          else
            cur << ch
          end
        else
          cur << ch
        end
        i += 1
      end
      parts << cur unless cur.empty?
      parts
    end
  end

  # Captures the rewritten sandboxed SQL generated by SQLQL::Core::Engine.
  class CapturingExecutor
    attr_reader :last_sql

    def initialize
      @last_sql = nil
    end

    def execute(sql)
      @last_sql = sql
      [{ "rewritten_sql" => sql }]
    end
  end

  class RuntimeState
    attr_accessor :roles, :tables, :compiled_commands, :schema, :engine, :parser, :executor,
                  :pending_table_name, :pending_columns

    def initialize
      reset!
    end

    def reset!
      @roles = {}
      @tables = []
      @compiled_commands = {}
      @schema = nil
      @parser = MiniSqlParser.new
      @executor = CapturingExecutor.new
      @engine = nil
      @pending_table_name = nil
      @pending_columns = []
    end
  end

  STATE = RuntimeState.new

  #: () -> bool
  def self.reset!
    STATE.reset!
    true
  end

  def self.parse_label(str)
    case str.to_s
    when "public" then :public
    when "internal" then :internal
    when "confidential" then :confidential
    when "pii" then :pii
    else
      raise ArgumentError, "unknown security label: #{str}"
    end
  end

  #: (String, String) -> bool
  def self.add_role(role_name, max_label)
    STATE.roles[role_name.to_s] = parse_label(max_label)
    true
  end

  #: (String) -> bool
  def self.begin_table(name)
    STATE.pending_table_name = name.to_s
    STATE.pending_columns = []
    true
  end

  #: (String, String, String) -> bool
  def self.add_column(name, label, pg_type)
    STATE.pending_columns << SQLQL::Core::ColumnSpec.new(
      name: name.to_s,
      label: parse_label(label),
      type: pg_type.to_s
    )
    true
  end

  # policy_kind: "none", "proc", "tenant", "public_or_owner"
  #: (String, String, String, untyped) -> bool
  def self.finish_table(policy_kind, arg1, arg2, policy_proc)
    policy = case policy_kind
    when "proc"
      FluxPolicyBridge.new(policy_proc)
    when "tenant"
      CompiledTenantPolicy.new(arg1, arg2)
    when "public_or_owner"
      CompiledPublicOrOwnerPolicy.new(arg1, arg2, "user_id")
    else
      nil
    end

    STATE.tables << SQLQL::Core::TableConfig.new(
      name: STATE.pending_table_name,
      columns: STATE.pending_columns,
      policy: policy
    )
    STATE.pending_table_name = nil
    STATE.pending_columns = []
    true
  end

  #: (String, String, String, String, String, String, String, String) -> String
  def self.define_insert_command(name, schema_name, table_name, allowed_roles_csv, arg_name, arg_type, ctx_name, ctx_type)
    allowed_roles = allowed_roles_csv.split(",").map { |r| r.strip }
    compiled = SQLQL::Core::CommandDSL.define(name) do |c|
      c.schema schema_name
      c.language :sql
      c.allowed_roles allowed_roles
      a_ref = c.arg arg_name, arg_type
      ctx_ref = c.ctx ctx_name, ctx_type
      c.returns :jsonb
      c.insert_into table_name do |i|
        i.values({ ctx_name => ctx_ref, arg_name => a_ref })
        i.returning "jsonb_build_object('id', id, '#{arg_name}', #{arg_name})"
      end
    end
    STATE.compiled_commands[name] = compiled
    compiled.to_sql(owner: "sqlql_writer", app_role: "sqlql_app")
  end

  #: () -> bool
  def self.build_engine!
    lp = SQLQL::Core::LabelPolicy.new(roles: STATE.roles)
    schema = SQLQL::Core::Schema.new(tables: STATE.tables, label_policy: lp)
    specs = []
    STATE.compiled_commands.each do |_k, compiled|
      specs << compiled.to_command_spec
    end
    registry = SQLQL::Core::CommandRegistry.new(commands: specs)
    STATE.schema = schema
    STATE.engine = SQLQL::Core::Engine.new(
      schema: schema,
      parser: STATE.parser,
      executor: STATE.executor,
      command_registry: registry,
      max_rows: 100
    )
    true
  end

  #: (String, String, Integer, Integer, String) -> Array[untyped]
  def self.run_query(sql, role, user_id, tenant_id, why)
    req = SQLQL::Core::QueryRequest.new(
      sql: sql,
      context: { "user_id" => user_id, :user_id => user_id, "tenant_id" => tenant_id, :tenant_id => tenant_id },
      role: role,
      actor: "user:#{user_id}",
      why: why,
      request_id: "flux-req-1"
    )
    res = STATE.engine.execute_query(req)
    if res.ok?
      [res.status, STATE.executor.last_sql.to_s]
    else
      [res.status, res.error.to_s]
    end
  end

  #: (String, String, String) -> String
  def self.infer_typescript(sql, role, iface_name)
    inferrer = SQLQL::Core::TypeInferrer.new(schema: STATE.schema, parser: STATE.parser)
    inferrer.infer(sql, role: role).to_typescript(interface_name: iface_name)
  end

  #: (String) -> String
  def self.command_sql(name)
    compiled = STATE.compiled_commands[name]
    return "" if compiled.nil?

    compiled.to_sql(owner: "sqlql_writer", app_role: "sqlql_app")
  end

  #: (Integer, String, String, Integer, Integer) -> Float
  def self.bench_query(iterations, sql, role, user_id, tenant_id)
    req = SQLQL::Core::QueryRequest.new(
      sql: sql,
      context: { "user_id" => user_id, :user_id => user_id, "tenant_id" => tenant_id, :tenant_id => tenant_id },
      role: role,
      actor: "bench:#{user_id}",
      why: "benchmark",
      request_id: "bench-1"
    )
    # Warmup
    i = 0
    while i < 200
      STATE.engine.execute_query(req)
      i += 1
    end

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    ok_count = 0
    j = 0
    while j < iterations
      res = STATE.engine.execute_query(req)
      ok_count += 1 if res.ok?
      j += 1
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    raise "benchmark query failed (#{ok_count}/#{iterations})" unless ok_count == iterations

    elapsed
  end

  #: (Array[String]) -> nil
  def self.main(args)
    app_file = args[0]
    mode = args[1] || "demo"
    iterations = (args[2] || "20000").to_i

    if app_file.nil? || app_file.empty?
      puts "Usage: sqlql-flux <app_file.rb> [demo|bench|console] [iterations]"
      return nil
    end

    dsl_path = File.expand_path("dsl.rb", __dir__)
    dsl = Fluxpinel.load(dsl_path)
    Fluxpinel.load(app_file)

    if mode == "bench"
      Fluxpinel.call(dsl, "run_bench", [iterations])
    elsif mode == "console"
      sess = Fluxpinel.session
      lines = [
        "SQLQLFlux.run_query('SELECT id, title FROM posts', 'anonymous', 0, 1, 'console check')[0]",
        "SQLQLFlux.run_query('SELECT email FROM users', 'member', 42, 7, 'console pii test')",
        "SQLQLFlux.infer_typescript('SELECT * FROM posts', 'member', 'PostRow')"
      ]
      lines.each do |line|
        puts "fx> #{line}"
        reply = Fluxpinel.feed(sess, line)
        puts reply
      end
    else
      Fluxpinel.call(dsl, "run_demo", [])
    end
    nil
  end
end
