# frozen_string_literal: true

# Entry point for Spinel AOT compiler verification (`rubocop-spinelable`).
# Exercises all public APIs and branches in `lib/sqlql/core/` with stub adapters
# (zero CRuby gems) so Spinel's whole-program type inference compiles and checks
# every core code path.

require_relative "../lib/sqlql/core"

class StubParser
  def parse(sql)
    if sql == "BAD_SYNTAX"
      raise SQLQL::Core::Parser::ParseError, "syntax error"
    end

    if sql == "MULTI"
      return SQLQL::Core::Parser::ParsedQuery.new(
        statement_count: 2,
        root: SQLQL::Core::Parser::SelectNode.new(select: true)
      )
    end

    if sql == "DELETE"
      return SQLQL::Core::Parser::ParsedQuery.new(
        statement_count: 1,
        root: SQLQL::Core::Parser::SelectNode.new(select: false)
      )
    end

    if sql == "CTE_MUTATION"
      cte_del = SQLQL::Core::Parser::SelectNode.new(select: false)
      root = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        cte_defs: [SQLQL::Core::Parser::CteDef.new(name: "d", query: cte_del)],
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "d")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    end

    if sql == "SCHEMA_QUAL"
      root = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "users", schema: "public")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    end

    if sql == "DISALLOWED"
      root = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "secrets_hidden")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    end

    if sql == "RECURSIVE"
      rec_query = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        table_refs: [
          SQLQL::Core::Parser::TableRef.new(name: "posts"),
          SQLQL::Core::Parser::TableRef.new(name: "tree")
        ]
      )
      root = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        recursive_cte: true,
        cte_defs: [SQLQL::Core::Parser::CteDef.new(name: "tree", query: rec_query)],
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "tree")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: root)
    end

    if sql == "PII"
      node = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "users", alias_name: "u")],
        column_refs: [SQLQL::Core::Parser::ColumnRef.new(table: "u", column: "email")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: node)
    end

    if sql == "NO_VISIBLE"
      node = SQLQL::Core::Parser::SelectNode.new(
        select: true,
        table_refs: [SQLQL::Core::Parser::TableRef.new(name: "pii_only")]
      )
      return SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: node)
    end

    cte_query = SQLQL::Core::Parser::SelectNode.new(
      select: true,
      table_refs: [SQLQL::Core::Parser::TableRef.new(name: "posts")]
    )
    node = SQLQL::Core::Parser::SelectNode.new(
      select: true,
      recursive_cte: false,
      cte_defs: [SQLQL::Core::Parser::CteDef.new(name: "recent_posts", query: cte_query)],
      table_refs: [
        SQLQL::Core::Parser::TableRef.new(name: "users", alias_name: "u"),
        SQLQL::Core::Parser::TableRef.new(name: "myself"),
        SQLQL::Core::Parser::TableRef.new(name: "recent_posts")
      ],
      column_refs: [
        SQLQL::Core::Parser::ColumnRef.new(table: "u", column: "id"),
        SQLQL::Core::Parser::ColumnRef.new(column: "name")
      ],
      select_targets: [
        SQLQL::Core::Parser::SelectTarget.new(kind: :star),
        SQLQL::Core::Parser::SelectTarget.new(kind: :column, table: "u", column: "id", alias_name: "uid"),
        SQLQL::Core::Parser::SelectTarget.new(kind: :func, func_name: "count", alias_name: "cnt"),
        SQLQL::Core::Parser::SelectTarget.new(kind: :literal, literal_type: "text", alias_name: "ver")
      ]
    )
    SQLQL::Core::Parser::ParsedQuery.new(statement_count: 1, root: node)
  end
end

class StubExecutor
  def initialize(mode: :ok)
    @mode = mode
  end

  def execute(_sql)
    if @mode == :error
      raise SQLQL::Core::ExecutionError, "db failure"
    elsif @mode == :too_many
      [{ "id" => 1 }, { "id" => 2 }, { "id" => 3 }]
    else
      [{ "id" => 1, "name" => "Alice" }]
    end
  end

  def execute_tabular(_sql)
    if @mode == :error
      raise SQLQL::Core::ExecutionError, "db failure"
    elsif @mode == :too_many
      SQLQL::Core::TabularResult.new(
        columns: [SQLQL::Core::TabularColumn.new(name: "id", pg_type: "int8", pg_oid: 20, pg_mod: -1)],
        column_values: [[1, 2, 3]],
        row_count: 3
      )
    else
      SQLQL::Core::TabularResult.new(
        columns: [
          SQLQL::Core::TabularColumn.new(name: "id", pg_type: "int8", pg_oid: 20, pg_mod: -1),
          SQLQL::Core::TabularColumn.new(name: "name", pg_type: "text", pg_oid: 25, pg_mod: -1)
        ],
        column_values: [[1], ["Alice"]],
        row_count: 1
      )
    end
  end

  def execute_procedure(schema:, function_name:, params:, correlation_comment: nil)
    [{ "schema" => schema, "function" => function_name, "count" => params.length, "tag" => correlation_comment }]
  end
end

class StubAuditLogger
  attr_reader :events

  def initialize
    @events = []
  end

  def record(event)
    @events << event
  end
end

# 1. Quoting
SQLQL::Core::Quoting.literal(42)
SQLQL::Core::Quoting.literal(3.14)
SQLQL::Core::Quoting.literal(true)
SQLQL::Core::Quoting.literal(false)
SQLQL::Core::Quoting.literal(nil)
SQLQL::Core::Quoting.literal("O'Reilly")

# 2. AuditEvent
ev = SQLQL::Core::AuditEvent.new(
  request_id: "req-1*/DROP",
  kind: :query,
  actor: "agent:bot",
  why: "check",
  statement: "SELECT 1"
)
ev.why_present?
ev.sql_correlation_comment

# 3. Schema & LabelPolicy
label_policy = SQLQL::Core::LabelPolicy.new(
  roles: {
    anonymous: :public,
    support: :internal,
    admin: :pii
  }
)

schema = SQLQL::Core::Schema.new(
  tables: [
    SQLQL::Core::TableConfig.new(
      name: :users,
      description: "Users table",
      columns: [
        SQLQL::Core::ColumnSpec.new(name: :id, label: :public, type: "bigint"),
        SQLQL::Core::ColumnSpec.new(name: :name, label: :public, type: "text"),
        SQLQL::Core::ColumnSpec.new(name: :email, label: :pii, type: "text")
      ],
      policy: ->(ctx, q) { "id = #{q.literal(ctx[:user_id])}" }
    ),
    SQLQL::Core::TableConfig.new(
      name: :posts,
      columns: %w[id user_id title]
    ),
    SQLQL::Core::TableConfig.new(
      name: :pii_only,
      columns: [SQLQL::Core::ColumnSpec.new(name: :ssn, label: :pii)]
    )
  ],
  virtual_ctes: [
    SQLQL::Core::VirtualCTE.new(
      name: :myself,
      columns: %w[user_id],
      description: "Current actor",
      builder: ->(ctx, q) { "SELECT #{q.literal(ctx[:user_id])} AS user_id" }
    )
  ],
  label_policy: label_policy
)

schema.tables
schema.virtual_ctes
schema.table_names
schema.fetch_table(:users).column_names

# 4. CTEBuilder direct parse path
parser = StubParser.new
builder = SQLQL::Core::CTEBuilder.new(schema: schema, context: { user_id: 1 }, role: "support", max_rows: 10, parser: parser)
builder.build("SELECT u.id FROM users u")

# 5. ArgSpec & CommandRegistry (RubyCommand + StoredProcCommand + Default ConfirmationStore)
all_types_cmd = SQLQL::Core::CommandSpec.new(
  name: :delete_user,
  description: "Delete user",
  args: [
    SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer, required: true),
    SQLQL::Core::ArgSpec.new(name: :score, type: :number, required: false),
    SQLQL::Core::ArgSpec.new(name: :hard, type: :boolean, required: false),
    SQLQL::Core::ArgSpec.new(name: :meta, type: :object, required: false),
    SQLQL::Core::ArgSpec.new(name: :tags, type: :array, required: false),
    SQLQL::Core::ArgSpec.new(name: :extra, type: :any, required: false)
  ],
  allowed_roles: %w[admin],
  requires_confirmation: true,
  preview_builder: ->(args, _ctx) { { "target" => args["user_id"] } },
  handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
    raise SQLQL::Core::CommandInputError, "bad id" if args["user_id"] == 0
    raise SQLQL::Core::ExecutionError, "boom" if args["user_id"] == -1

    { "deleted" => args["user_id"] }
  end
)

proc_cmd = SQLQL::Core::CommandSpec.new(
  name: :suspend_user,
  description: "Suspend user",
  args: [
    SQLQL::Core::ArgSpec.new(name: :user_id, type: :integer, required: true),
    SQLQL::Core::ArgSpec.new(name: :note, type: :string, required: false)
  ],
  allowed_roles: %w[support admin],
  handler: SQLQL::Core::StoredProcCommand.new(schema: "app", function_name: "cmd_suspend_user")
)

registry = SQLQL::Core::CommandRegistry.new(commands: [all_types_cmd, proc_cmd])
registry.command?("delete_user")
registry.all
registry.visible_for_role("support")
registry.visible_for_role("admin")

# Default ConfirmationStore (tests Random.urandom + Time.now.to_i)
default_store = SQLQL::Core::ConfirmationStore.new
ch = default_store.create(command_name: "delete_user", args: { "user_id" => 1 }, actor: "a", role: "admin", preview: {})
default_store.consume(token: ch.token, command_name: "delete_user", args: { "user_id" => 1 }, actor: "a", role: "admin")
default_store.consume(token: ch.token, command_name: "delete_user", args: { "user_id" => 1 }, actor: "a", role: "admin")

# 6. Engine (Query + Command + Audit + Confirmation + Error paths)
executor = StubExecutor.new(mode: :ok)
audit_logger = StubAuditLogger.new

engine = SQLQL::Core::Engine.new(
  schema: schema,
  parser: parser,
  executor: executor,
  require_why: true,
  max_rows: 2,
  audit_logger: audit_logger,
  command_registry: registry,
  command_executor: executor,
  confirmation_store: default_store
)

q_ok = engine.execute_query(
  SQLQL::Core::QueryRequest.new(
    sql: "SELECT u.id, name FROM users u JOIN myself ON u.id = myself.user_id",
    context: { user_id: 1 },
    role: "support",
    actor: "agent:cs-bot",
    why: "Investigate ticket",
    request_id: "req-1"
  )
)

q_denied = engine.execute_query(
  SQLQL::Core::QueryRequest.new(
    sql: "PII",
    context: { user_id: 1 },
    role: "support",
    actor: "agent:cs-bot",
    why: "Check email",
    request_id: "req-2"
  )
)

engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "", why: "empty"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SELECT 1", why: nil))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "BAD_SYNTAX", why: "test"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "MULTI", why: "test"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "DELETE", why: "test"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "CTE_MUTATION", why: "test"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SCHEMA_QUAL", why: "test"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "DISALLOWED", why: "test"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "RECURSIVE", why: "test", role: "support"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "NO_VISIBLE", why: "test", role: "support"))
engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SELECT 1", why: "test", role: "ghost"))

err_engine = SQLQL::Core::Engine.new(schema: schema, parser: parser, executor: StubExecutor.new(mode: :error))
q_err = err_engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SELECT 1", context: { user_id: 1 }))

limit_engine = SQLQL::Core::Engine.new(schema: schema, parser: parser, executor: StubExecutor.new(mode: :too_many), max_rows: 2)
q_limit = limit_engine.execute_query(SQLQL::Core::QueryRequest.new(sql: "SELECT 1", context: { user_id: 1 }))

c_proc = engine.execute_command(
  SQLQL::Core::CommandRequest.new(
    name: "suspend_user",
    args: { "user_id" => 42, "note" => "abuse" },
    context: { user_id: 1 },
    role: "support",
    actor: "agent:cs-bot",
    why: "Abuse report",
    request_id: "req-3"
  )
)

c_step1 = engine.execute_command(
  SQLQL::Core::CommandRequest.new(
    name: "delete_user",
    args: { "user_id" => 9, "score" => 1.5, "hard" => true, "meta" => { "k" => "v" }, "tags" => ["a"], "extra" => "x" },
    context: { user_id: 1 },
    role: "admin",
    actor: "human:alice",
    why: "GDPR erase",
    request_id: "req-4"
  )
)

c_step2 = engine.execute_command(
  SQLQL::Core::CommandRequest.new(
    name: "delete_user",
    args: { "user_id" => 9, "score" => 1.5, "hard" => true, "meta" => { "k" => "v" }, "tags" => ["a"], "extra" => "x" },
    context: { user_id: 1 },
    role: "admin",
    actor: "human:alice",
    why: "GDPR erase",
    request_id: "req-5",
    confirmation_token: c_step1.confirmation_token
  )
)

engine.execute_command(SQLQL::Core::CommandRequest.new(name: "delete_user", args: { "user_id" => 9 }, role: "support", why: "nope"))
engine.execute_command(SQLQL::Core::CommandRequest.new(name: "unknown", args: {}, role: "admin", why: "nope"))
engine.execute_command(SQLQL::Core::CommandRequest.new(name: "delete_user", args: { "user_id" => "bad" }, role: "admin", why: "nope"))

# 7. Principal & TrustPolicy (Inbound WIF / OIDC)
trust_policy = SQLQL::Core::TrustPolicy.new(
  rules: [
    SQLQL::Core::TrustRule.new(
      issuer: "https://token.actions.githubusercontent.com",
      audience: "https://sqlql.example.com",
      match: { "repository" => "acme/app", "ref" => ["refs/heads/main", "refs/heads/release"] },
      role: "admin",
      actor_claim: "sub",
      actor_prefix: "wif:github:",
      context_claims: { user_id: "uid" },
      acting_for_claim: "acting_for",
      auth_method: :wif
    )
  ]
)
wif_claims = SQLQL::Core::VerifiedClaims.new(
  issuer: "https://token.actions.githubusercontent.com",
  subject: "repo:acme/app:ref:refs/heads/main",
  audience: ["https://sqlql.example.com"],
  claims: {
    "sub" => "repo:acme/app:ref:refs/heads/main",
    "repository" => "acme/app",
    "ref" => "refs/heads/main",
    "uid" => 7,
    "acting_for" => "human:alice"
  }
)
wif_principal = trust_policy.resolve(wif_claims)
anon_principal = SQLQL::Core::Principal.anonymous

# 8. CommandDSL (PL/pgSQL + SQL shorthand + to_command_spec + separate_approver)
dsl_cmd = SQLQL::Core::CommandDSL.define(:cancel_order) do |c|
  c.description "Cancel order"
  c.schema "app"
  c.allowed_roles %w[admin]
  c.requires_confirmation true
  oid = c.arg :order_id, :bigint, description: "Order ID"
  reason = c.arg :reason, :text, required: false
  uid = c.ctx :user_id, :bigint
  st = c.var :status, :text
  c.select_into st, "SELECT status FROM public.orders WHERE id = #{oid} FOR UPDATE"
  c.guard "#{st} = #{c.lit('pending')}", error: "not pending", errcode: "P0001"
  c.update :orders do |u|
    u.set({ status: c.lit("cancelled"), reason: reason, cancelled_by: uid })
    u.where "id = #{oid}"
  end
  c.insert_into :order_events do |i|
    i.values({ order_id: oid, actor_id: uid })
    i.returning "id"
  end
  c.returns :jsonb
  c.return_expr "jsonb_build_object('order_id', #{oid})"
end
dsl_sql = dsl_cmd.to_sql(owner: "sqlql_writer", app_role: "sqlql_app")
dsl_drop = dsl_cmd.to_drop_sql

sql_short_cmd = SQLQL::Core::CommandDSL.define(:purge_draft) do |c|
  c.schema "app"
  c.language :sql
  c.returns "TABLE(id bigint)"
  did = c.arg :draft_id, :bigint
  c.delete_from :drafts do |d|
    d.where "id = #{did}"
    d.returning "id"
  end
end
sql_short_cmd.to_sql(app_role: "sqlql_app")

sep_spec = SQLQL::Core::CommandSpec.new(
  name: :purge_tenant,
  args: [SQLQL::Core::ArgSpec.new(name: :tenant_id, type: :integer)],
  allowed_roles: %w[admin],
  requires_confirmation: true,
  separate_approver: true,
  approver_roles: %w[human_admin],
  handler: SQLQL::Core::RubyCommand.new { |args, _ctx| { "purged" => args["tenant_id"] } }
)
registry.register(dsl_cmd.to_command_spec)
registry.register(sep_spec)

sep1 = engine.execute_command(
  SQLQL::Core::CommandRequest.new(name: "purge_tenant", args: { "tenant_id" => 5 }, principal: wif_principal, why: "cleanup")
)
engine.approve_command(token: sep1.confirmation_token, approver: "human:bob", approver_role: "human_admin")
sep2 = engine.execute_command(
  SQLQL::Core::CommandRequest.new(
    name: "purge_tenant",
    args: { "tenant_id" => 5 },
    principal: wif_principal,
    why: "cleanup",
    confirmation_token: sep1.confirmation_token
  )
)

# 9. LiveQueryParser & LiveQueryManager
live_parsed = SQLQL::Core::LiveQueryParser.parse("SELECT u.id, name FROM users u EMIT CHANGES;")
live_manager = SQLQL::Core::LiveQueryManager.new(engine: engine)
live_events = []
sub_res = live_manager.subscribe(
  SQLQL::Core::QueryRequest.new(
    sql: "SELECT u.id, name FROM users u EMIT CHANGES",
    principal: wif_principal,
    why: "watch users"
  )
) { |upd| live_events << upd.event_type }
live_manager.handle_change(SQLQL::Core::ChangeEvent.new(table: "users", operation: :insert, record_id: 1))
live_manager.handle_change(SQLQL::Core::ChangeEvent.resync(lsn: "0/100"))
live_manager.unsubscribe(sub_res.subscription.id)

# 10. TypeInferrer (TypeScript & RBS generation)
inferrer = SQLQL::Core::TypeInferrer.new(schema: schema, parser: parser)
inferred = inferrer.infer("SELECT * FROM users", role: "support")
ts_out = inferred.to_typescript(interface_name: "UserRow")
rbs_out = inferred.to_rbs(type_name: "user_row")

# 11. Tabular query execution (CTEBuilder#build_tabular + Engine#execute_tabular_query)
tab_cte = SQLQL::Core::CTEBuilder.new(schema: schema, context: { user_id: 1 }, role: "support", max_rows: 10, parser: parser)
tab_sql = tab_cte.build_tabular("SELECT id, name FROM users")
tab_req = SQLQL::Core::QueryRequest.new(sql: "SELECT id, name FROM users", principal: wif_principal, why: "arrow export")
q_tab_direct = engine.execute_tabular_query(tab_req, tabular_executor: engine.executor)
q_tab_fallback = engine.execute_tabular_query(tab_req)
tab_rows = q_tab_direct.tabular.to_rows

puts "query=#{q_ok.status} denied=#{q_denied.status} err=#{q_err.status} limit=#{q_limit.status} proc=#{c_proc.status} step1=#{c_step1.status} step2=#{c_step2.status} sep=#{sep2.status} dsl=#{dsl_sql.include?('SECURITY DEFINER') && dsl_drop.include?('DROP FUNCTION')} wif=#{!wif_principal.nil? && anon_principal.anonymous?} live=#{live_parsed.live? && live_events.length == 1} ts=#{ts_out.include?('export interface UserRow')} rbs=#{rbs_out.include?('type user_row')} tab=#{q_tab_direct.status == 200 && q_tab_fallback.status == 200 && tab_sql.include?('__sqlql_user_query') && tab_rows.length == 1} events=#{audit_logger.events.length}"
