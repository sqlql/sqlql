# frozen_string_literal: true

# Dynamic Ruby DSL executed by Fluxpinel's embedded interpreter at runtime.
#
# Pure Spinel REFUSES this file (`instance_eval`, `method_missing`, `define_method`,
# `send`). With Fluxpinel, this dynamic DSL lives right alongside the AOT-compiled
# `SQLQL::Core` kernel inside ONE native binary — and changing this file or any
# app file (`apps/*.rb`) requires ZERO recompilation!

class TableDSL
  attr_reader :table_name, :columns, :policy_kind, :policy_arg1, :policy_arg2, :policy_proc

  def initialize(table_name)
    @table_name = table_name.to_s
    @columns = []
    @policy_kind = "none"
    @policy_arg1 = ""
    @policy_arg2 = ""
    @policy_proc = nil
  end

  # Dynamic metaprogramming: public_column, internal_column, confidential_column, pii_column
  # are NOT statically defined — method_missing defines them on first call via define_method!
  def method_missing(name, *args, &block)
    if name.to_s =~ /\A(public|internal|confidential|pii)_column\z/
      label = $1
      self.class.define_method(name) do |col_name, pg_type = :text|
        @columns << [col_name.to_s, label, pg_type.to_s]
      end
      return send(name, *args)
    end
    super
  end

  def respond_to_missing?(name, include_private = false)
    name.to_s.match?(/\A(public|internal|confidential|pii)_column\z/) || super
  end

  # Arbitrary Ruby closure evaluated across the AOT <-> Fluxpinel boundary!
  def policy(&blk)
    @policy_kind = "proc"
    @policy_proc = blk
  end

  # Declarative policies compiled straight into AOT native code (zero interpreter cost per query)
  def tenant_scope(column, ctx_key: :tenant_id)
    @policy_kind = "tenant"
    @policy_arg1 = column.to_s
    @policy_arg2 = ctx_key.to_s
  end

  def public_or_owner(public_col: :is_public, owner_col: :user_id)
    @policy_kind = "public_or_owner"
    @policy_arg1 = public_col.to_s
    @policy_arg2 = owner_col.to_s
  end
end

class AppDSL
  attr_reader :app_title, :demo_cases, :bench_cases

  def initialize
    @app_title = "SQLQL App"
    @demo_cases = []
    @bench_cases = []
    @commands = []
  end

  def title(text)
    @app_title = text.to_s
  end

  def roles(map)
    map.each { |k, v| SQLQLFlux.add_role(k.to_s, v.to_s) }
  end

  def table(name, &blk)
    t = TableDSL.new(name)
    t.instance_eval(&blk)
    SQLQLFlux.begin_table(t.table_name)
    t.columns.each do |col_name, label, pg_type|
      SQLQLFlux.add_column(col_name, label, pg_type)
    end
    SQLQLFlux.finish_table(t.policy_kind, t.policy_arg1, t.policy_arg2, t.policy_proc)
  end

  def insert_command(name, schema:, into:, roles:, arg:, ctx:)
    arg_name, arg_type = arg
    ctx_name, ctx_type = ctx
    SQLQLFlux.define_insert_command(
      name.to_s,
      schema.to_s,
      into.to_s,
      roles.map(&:to_s).join(","),
      arg_name.to_s,
      arg_type.to_s,
      ctx_name.to_s,
      ctx_type.to_s
    )
    @commands << name.to_s
  end

  def check(label, sql:, role:, user_id: 42, tenant_id: 7, why: "demo")
    @demo_cases << {
      label: label,
      sql: sql,
      role: role.to_s,
      user_id: user_id,
      tenant_id: tenant_id,
      why: why
    }
  end

  def benchmark(label, sql:, role:, user_id: 42, tenant_id: 7)
    @bench_cases << {
      label: label,
      sql: sql,
      role: role.to_s,
      user_id: user_id,
      tenant_id: tenant_id
    }
  end

  def run_demo
    puts "=== #{@app_title} ==="
    @demo_cases.each do |c|
      status, output = SQLQLFlux.run_query(c[:sql], c[:role], c[:user_id], c[:tenant_id], c[:why])
      puts "[#{status}] #{c[:label]}"
      puts "  -> #{output}"
    end

    @commands.each do |cmd_name|
      puts "\n--- Compiled CommandDSL (#{cmd_name}) ---"
      puts SQLQLFlux.command_sql(cmd_name)
    end

    puts "\n--- AOT TypeInferrer (member) ---"
    puts SQLQLFlux.infer_typescript("SELECT * FROM users", "member", "MemberUserRow")
  end

  def run_bench(iterations)
    puts "=== Benchmark: #{@app_title} (#{iterations} iterations each) ==="
    @bench_cases.each do |c|
      elapsed = SQLQLFlux.bench_query(iterations, c[:sql], c[:role], c[:user_id], c[:tenant_id])
      qps = (iterations / elapsed).round
      us_per_q = (elapsed * 1_000_000.0 / iterations).round(2)
      puts format("  %-38s %7.4fs  (%7d q/s, %6.2f us/query)", c[:label], elapsed, qps, us_per_q)
    end
  end
end

APP_DSL = AppDSL.new

def sqlql_app(&blk)
  SQLQLFlux.reset!
  APP_DSL.instance_eval(&blk)
  SQLQLFlux.build_engine!
end

APP_DSL
