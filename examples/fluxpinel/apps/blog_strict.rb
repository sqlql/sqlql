# frozen_string_literal: true

# Hot-swapped strict multi-tenant app definition!
# Run with the EXACT SAME compiled `sqlql-flux` binary — ZERO RECOMPILATION!

sqlql_app do
  title "Demo Blog (Strict Enterprise Policy - Hot Swapped!)"

  roles anonymous: :public, member: :public, admin: :pii

  table :users do
    public_column :id, :bigint
    confidential_column :name, :text
    pii_column :email, :text
    confidential_column :tenant_id, :bigint

    # Dynamic Ruby proc adding deleted_at + tenant isolation on the fly!
    policy { |ctx, q| "deleted_at IS NULL AND tenant_id = #{q.literal(ctx[:tenant_id])}" }
  end

  table :posts do
    public_column :id, :bigint
    public_column :title, :text
    internal_column :user_id, :bigint

    policy { |ctx, q| "published_at IS NOT NULL AND tenant_id = #{q.literal(ctx[:tenant_id])}" }
  end

  check "Strict policy: member cannot even see users.name (403!)",
        sql: "SELECT id, name FROM users",
        role: :member,
        user_id: 42,
        tenant_id: 99

  check "Strict policy: rewritten CTE uses new dynamic Ruby proc immediately!",
        sql: "SELECT id, title FROM posts",
        role: :member,
        user_id: 42,
        tenant_id: 99
end
