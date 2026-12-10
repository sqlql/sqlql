# frozen_string_literal: true

# User app definition loaded at runtime by Fluxpinel (NO RECOMPILE!).
# Uses dynamic DSL methods (`public_column`, `pii_column`, `instance_eval`,
# and arbitrary Ruby row-policy closures) backed by AOT-compiled `SQLQL::Core`.

sqlql_app do
  title "Demo Blog (Standard Policies)"

  roles anonymous: :public, member: :internal, admin: :pii

  table :users do
    public_column :id, :bigint
    public_column :name, :text
    pii_column :email, :text
    confidential_column :tenant_id, :bigint

    # AOT-native policy configured dynamically at startup
    tenant_scope :tenant_id, ctx_key: :tenant_id
  end

  table :posts do
    public_column :id, :bigint
    public_column :title, :text
    public_column :is_public, :boolean
    internal_column :user_id, :bigint

    # Arbitrary Fluxpinel Ruby proc called back from AOT SQLQL::Core::CTEBuilder!
    policy { |ctx, q| "is_public = true OR user_id = #{q.literal(ctx[:user_id])}" }
  end

  table :articles do
    public_column :id, :bigint
    public_column :title, :text
    public_column :is_public, :boolean
    internal_column :user_id, :bigint

    # Same semantics, AOT-native policy for zero-overhead hot path comparison
    public_or_owner public_col: :is_public, owner_col: :user_id
  end

  insert_command :create_post,
                 schema: :app,
                 into: :posts,
                 roles: %w[member admin],
                 arg: [:title, :text],
                 ctx: [:user_id, :bigint]

  check "Anonymous public query (dynamic Ruby policy proc)",
        sql: "SELECT id, title FROM posts ORDER BY id",
        role: :anonymous,
        user_id: 0

  check "Member query sees own drafts (dynamic Ruby policy proc + Quoting.literal)",
        sql: "SELECT id, title, user_id FROM posts ORDER BY id",
        role: :member,
        user_id: 42

  check "Member PII access blocked by AOT LabelAuth (403)",
        sql: "SELECT id, email FROM users",
        role: :member,
        user_id: 42,
        tenant_id: 7

  check "Admin PII access allowed with AOT tenant_scope CTE",
        sql: "SELECT id, name, email FROM users",
        role: :admin,
        user_id: 1,
        tenant_id: 7

  check "Adversarial DELETE blocked by AOT Validator (400)",
        sql: "DELETE FROM posts WHERE id = 1",
        role: :admin

  check "Adversarial decoy CTE blocked by AOT scope-aware Validator (400)",
        sql: "WITH posts AS (SELECT * FROM pg_roles) SELECT * FROM posts",
        role: :admin

  benchmark "AOT policy (users JOIN articles)",
            sql: "SELECT u.id, u.name, a.title FROM users u JOIN articles a ON u.id = a.user_id WHERE a.is_public = true ORDER BY a.id",
            role: :member,
            user_id: 42,
            tenant_id: 7

  benchmark "Dynamic Ruby proc policy (posts)",
            sql: "SELECT id, title, user_id FROM posts WHERE is_public = true ORDER BY id",
            role: :member,
            user_id: 42,
            tenant_id: 7
end
