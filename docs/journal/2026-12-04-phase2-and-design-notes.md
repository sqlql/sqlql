# SQLQL Development Journal — 2026-12-04

Phase 2 実装完了、本物の `matz/spinel` コンパイラによる Core の AOT 検証達成、および次フェーズに向けた 3 つの主要設計（認証・WIF、`CommandDSL`、DB Migration 戦略）の構想メモ。

---

## 1. Phase 2 完了サマリー（実装・検証済み）

CRuby アダプタ、Addon / Standalone 共通の Command 基盤、および AI エージェント向け MCP サーバーを TDD（`test-unit`）で実装した。

### 実装したコンポーネント
1. **Core Command 基盤（Spinelable 厳守）**
   - `lib/sqlql/core/command.rb`
     - `ArgSpec` / `CommandSpec` / `CommandRegistry` / `CommandRequest` / `CommandResponse`
     - 差し替え可能な 2 つのコマンドバックエンド：
       - `RubyCommand`: Rails Addon 等で既存サービス／モデル処理を呼び出すバックエンド
       - `StoredProcCommand`: Standalone 向けの PostgreSQL `SECURITY DEFINER` ストアドプロシージャ呼び出しバックエンド（識別子バリデーション、引数順解決、相関コメント付き委譲）
     - `ConfirmationStore`: 破壊的操作（`requires_confirmation: true`）の 2 段階確認。TTL・ワンタイム消費・`(command_name, args, actor, role)` の完全一致検証によりリプレイや引数改ざんを防止
   - `lib/sqlql/core/engine.rb`
     - `Engine#execute_command`: `require_why` 検証、ロール認可、引数検証、2 段階確認（`202` + `confirmation_token` / `preview` → 確認後 `200`）、`CommandInputError`（400）と内部例外（500 サニタイズ）の分離、`AuditEvent` 記録
   - `lib/sqlql/core/schema.rb`
     - `Schema#tables` / `Schema#virtual_ctes` および `type` / `description` メタデータを追加

2. **PostgreSQL アダプタ**
   - `lib/sqlql/adapters/pg/executor.rb`
     - `read_url` / `write_url` 分離（単一 `url` 指定時は接続を共有フォールバック）
     - トランザクション内 `SET TRANSACTION READ ONLY`（Query 時）および `SET LOCAL statement_timeout`（RDS Proxy / PgBouncer トランザクションプーリング安全）
     - `JSON_AGG` の `NULL` → `[]` 変換と JSON パース
     - `exec_params` による安全なストアド実行
     - `PG::QueryCanceled` / `PG::ConnectionBad` / `PG::Error` をすべてサニタイズし `SQLQL::Core::ExecutionError` へ変換

3. **Rack HTTP アダプタ**
   - `lib/sqlql/adapters/rack/app.rb`
     - `POST /sqlql`（JSON / raw SQL 両対応）および `POST /sqlql/commands/:name`
     - `Authorization: Bearer` 認証、`X-SQLQL-Why` ヘッダ、`max_response_bytes` ガード（`413`）、Rack 3 小文字ヘッダ、`Core::Engine` への薄い委譲（`200/202/400/401/403/404/405/413/500`）

4. **MCP サーバーアダプタ**
   - `lib/sqlql/adapters/mcp/server.rb`
     - `Core::Schema` と `Core::CommandRegistry` から 3 ツールを自動生成：
       - `describe_schema`: ロール別可視カラム・テーブル・仮想 CTE・実行可能コマンドのみを返却（不可視 PII カラム名や全カラム不可視テーブルは露出しない）
       - `query`: `sql`・`why` 必須
       - `run_command`: `name`・`args`・`why` 必須 + `confirmation_token` 対応（ロール別コマンド `enum` 自動反映）
     - トランスポート非依存 JSON-RPC 2.0 ハンドラ（`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`）

### 検証結果
- `bundle exec rake`: **48 tests, 227 assertions, 0 failures, 0 errors**
- `bundle exec rake lint:spinelable`: **9 files checked, 0 violations**

---

## 2. 本物の `matz/spinel` + `bash0C7/rubocop-spinelable` による実コンパイル検証

`bash0C7/rubocop-spinelable`（`Spinelable/Refusal` cop：裏で `spinel --emit-types` を実行しコンパイラ自身の refusal を行番号付きで報告する RuboCop プラグイン）を導入し、`matz/spinel`（`2026.11.29+2013`）を手元ビルドして `lib/sqlql/core/` を実際に検証した。

### 整備したファイル
- `script/spinel_core_entry.rb`: ライブラリ検証用の `Entry` ハーネス（外部 gem ゼロで `lib/sqlql/core/` 全クラスの主要分岐・例外パス・`Random.urandom`・`Time.now.to_i` まで網羅実行）
- `.rubocop.yml`: `Spinelable/Refusal` を `lib/sqlql/core/**/*.rb` + `Entry: script/spinel_core_entry.rb` 向けに構成
- `Rakefile`: `bundle exec rake lint:spinel` タスクを追加
- `docs/spinelable.md`: 2 層検証体制を更新

### 検証結果
- `bundle exec rake lint:spinel`: **10 files inspected, no offenses detected**（修正ゼロで一発通過）
- `spinel script/spinel_core_entry.rb`: ネイティブバイナリ化成功
- `spinel-diff script/spinel_core_entry.rb`: **`spinel diff: same`**（CRuby と完全一致）

これにより、Phase 5 を待たずに **「Layer 1: 高速な自作 Prism AST リンタ＋依存境界チェック」＋「Layer 2: 実 Spinel コンパイラによる全パス型推論・コンパイル検証」** の 2 層体制が確立できた。

---

## 3. 設計構想 ①：認証と WIF（Workload Identity Federation）

### 3.1 基本方針：Core と Adapter の責務分離
- **Core（Spinelable）** は認証方式（Cookie / JWT / OAuth / Devise / API Key）を知らず、型付きの **`Principal`** だけを受け取る：
  - `actor`: 監査主体（例: `"user:42"`, `"agent:cs-bot"`, `"wif:github:acme/app"`）
  - `role`: 認可ロール（`LabelPolicy` / `CommandSpec#allowed_roles` に直結）
  - `context`: Row-level policy・`VirtualCTE`（`myself` 等）へ渡す属性（`user_id`, `tenant_id` 等）
  - `acting_for`（任意）: AI エージェントが人間の代理で動く場合の On-Behalf-Of 監査情報
  - `auth_method`: 認証経路（`:oidc`, `:wif`, `:session`, `:bearer_token`, `:rails`, `:anonymous`）
- **Adapter** が HTTP / MCP / Rails から認証情報を検証して `Principal` を解決する。

### 3.2 利用モード別の標準認証方式
1. **Rails / Rack Addon モード**
   - 既存アプリ認証（Devise / Rails 8 built-in auth / Warden / 社内 SSO）から `current_user` を `Principal` へ写像する薄いブリッジ。
   - MCP エンドポイントのみ、Scoped API Token または OAuth 2.1 を被せる。
2. **Standalone モード**
   - **方式 A（OIDC / JWT + JWKS 検証）**: 外部 IdP（Auth0 / Clerk / Google / Entra ID / Keycloak 等）対応。ステートレスで Aurora Reader / RDS Proxy / Cloudflare Workers と相性抜群。
   - **方式 B（PostgreSQL 完結セッション / API トークン）**:
     - `auth` スキーマ（`auth.sessions` / `auth.api_tokens`）に隔離し、Query 許可テーブルには絶対に含めない。
     - トークンは生文字列を保存せず SHA-256 ハッシュのみ保持。
     - 検証・発行・失効は専用 `SECURITY DEFINER` 関数経由でのみ実行。
   - **匿名アクセス切替**: Admin / MCP では未認証即 `401`（fail-closed）、公開 Web アプリでは `role: "anonymous"`（`:public` ラベルのみ）を許容できる設計にする。
   - **Cookie 認証時の CSRF 対策**: `Authorization: Bearer` 以外に `HttpOnly` Cookie を使う場合、Rack アダプタ側で `Origin` / `Sec-Fetch-Site` 検証を行う。
3. **AI エージェント / MCP 特有のセキュリティ**
   - **権限ダウングレード（Scoped Short-lived Token）**: 人間が `admin`（`pii` 可）でも、AI エージェントへ渡すトークンは `support`（`pii` 不可・短命）に一段落とす運用を前提とする。
   - **2 段階確認の「承認者分離（Human-in-the-loop）」**:
     - 現在の `ConfirmationStore` は同一 `actor` がトークンを再送する方式だが、AI エージェント相手だと自演実行リスクが残る。
     - 将来拡張として「エージェントは `pending` 作成と承認 URL 返却のみ行い、実際の承認は人間自身の認証セッション（別 `actor` / 管理画面 / Slack 等）で行う」モードを追加する。
   - **MCP OAuth 2.1 + PKCE**: 標準 MCP クライアント（Claude / Cursor 等）から直接接続できる構成を見据える。

### 3.3 WIF（Workload Identity Federation）の 2 方向対応
SQLQL では WIF が **Inbound** と **Outbound** の両方で強く活きる。

1. **Inbound WIF（静的 API キーなしで CI / バッチ / AI エージェントから叩く）**
   - GitHub Actions・Google Cloud（Cloud Run / GKE）・AWS・Kubernetes（ServiceAccount / SPIFFE）の OIDC JWT を `Authorization: Bearer` で受け取る。
   - **Adapter (`Adapters::Auth::OIDCVerifier`)**: JWKS キャッシュ＋署名・`exp`・`nbf`・`iss`・`aud` を検証し、`VerifiedClaims` を返す。
   - **Core (`Core::TrustPolicy` / `Core::TrustRule` — Spinelable)**: `issuer` / `audience` / クレーム一致条件（`repository`, `ref`, `email`, `sub` 等）から決定的に `Principal` を構築する。
   - これにより **人間向け OIDC とワークロード向け WIF を同一の抽象で統一** できる。

2. **Outbound WIF（SQLQL → PostgreSQL のパスワードレス接続）**
   - Managed Cloud での DB パスワード管理を排除する：
     - **AWS RDS / Aurora**: IAM DB Authentication（IRSA / ECS Task Role / Pod Identity → 15 分短命トークン）
     - **Google Cloud SQL**: Workload Identity + Cloud SQL IAM Auth（OAuth2 トークン / Auth Proxy）
     - **Azure Flexible Server**: Managed Identity / Entra ID WIF（`ossrdbms-aad` トークン）
   - `Adapters::Pg::Executor` の `connection_factory` に `token_provider`（期限前リフレッシュ付き）を差し込むだけで対応可能。Phase 4 の Terraform 生成でも固定 DB パスワードレス構成をデフォルトにできる。

---

## 4. 設計構想 ②：ストアドプロシージャ記述用 `CommandDSL`（Spinelable）

PL/pgSQL 手書きの苦痛（ボイラープレート、`SECURITY DEFINER` の設定漏れ、引数名とカラム名の衝突）を解消し、1 つの Ruby 定義から DDL とランタイム契約を同時生成する。

### 4.1 設計原則
- **Spinelable 厳守**: `instance_eval` / `method_missing` / `**splat` 禁止。必ず明示ブロック引数（`|c|`, `|u|`, `|i|`）で書く。
- **Single Source of Truth（1 定義 → 3 出力）**:
  1. Deploy DDL（`CREATE OR REPLACE FUNCTION` + `SECURITY DEFINER` + `SET search_path = pg_catalog, <schema>` + `ALTER FUNCTION ... OWNER TO` + `REVOKE ALL ... FROM PUBLIC` + `GRANT EXECUTE ... TO <app_role>`）
  2. Rollback DDL（`DROP FUNCTION IF EXISTS`）
  3. ランタイム用 `Core::CommandSpec` + `Core::StoredProcCommand`（そのまま `CommandRegistry` へ登録され HTTP / MCP スキーマへ自動反映）
- **`c.arg` と `c.ctx` の厳格な分離**:
  - `c.arg(:order_id, :bigint)`: クライアント入力（HTTP / MCP のパラメータとして公開）。PL/pgSQL 内では `p_order_id` に自動プレフィックス。
  - `c.ctx(:user_id, :bigint)`: サーバー側認証済み `context` から自動注入（クライアントから改ざん不可）。PL/pgSQL 内では `p_ctx_user_id`。
  - `c.var(:current_status, :text)`: ローカル変数（`v_current_status`）。
  - 変数／引数を `ParamRef` / `VarRef` オブジェクトとして返すことで、PL/pgSQL 定番の「引数名とカラム名の衝突バグ」を構造的に防ぐ。
- **構造化ステップ＋生 SQL エスケープハッチのハイブリッド**:
  - 頻出操作：`c.select_into`, `c.guard(..., error:, errcode:)`, `c.update`, `c.insert_into`, `c.delete_from`, `c.return_query`
  - 複雑クエリ向けエスケープハッチ：`c.sql(...)` / `c.plpgsql(...)`
  - SQL 式は素直な PostgreSQL 式を許しつつ、安全なリテラル埋め込み用ヘルパー `c.lit(value)`（内部で `Core::Quoting.literal` を呼ぶ）を提供
  - 単純な 1 クエリ更新向けに `LANGUAGE sql` モードも検討
- **ドメインエラー透過規約**:
  - `c.guard` は `RAISE EXCEPTION '...' USING ERRCODE = 'P0001'`（ユーザー定義コード帯 `P0001`〜`P0099`）を生成。
  - `Adapters::Pg::Executor` 側で `P0001`〜`P0099` のみ `Core::CommandInputError`（クライアントへ安全に 400 返却）へ変換し、それ以外の PG 内部エラーは従来どおり 500 サニタイズする。

### 4.2 DSL 記述イメージ
```ruby
cancel_order = SQLQL::Core::CommandDSL.define(:cancel_order) do |c|
  c.description "Cancel a pending order"
  c.schema "app"
  c.allowed_roles %w[support admin]
  c.requires_confirmation true

  order_id = c.arg :order_id, :bigint, description: "Target order ID"
  reason   = c.arg :reason,   :text,   required: false
  actor_id = c.ctx :user_id,  :bigint

  current_status = c.var :current_status, :text

  c.select_into current_status,
    "SELECT status FROM public.orders WHERE id = #{order_id} FOR UPDATE"

  c.guard "#{current_status} IS NOT NULL", error: "order not found", errcode: "P0002"
  c.guard "#{current_status} = #{c.lit('pending')}", error: "only pending orders can be cancelled"

  c.update :orders do |u|
    u.set status: c.lit("cancelled"), cancel_reason: reason, cancelled_by: actor_id, updated_at: "NOW()"
    u.where "id = #{order_id}"
  end

  c.returns :jsonb
  c.return_query "SELECT jsonb_build_object('order_id', #{order_id}, 'status', 'cancelled')"
end
```

---

## 5. 設計構想 ③：DB Migration 戦略（Forward-only + 宣言的 `db sync`）

### 5.1 `migrate:down` を持たない（Forward-only）割り切り
- 本番でリリース後にデータが入った状態で `down`（`DROP COLUMN` 等）を流すことは事実上できず、現実の切り戻しは **Roll-forward（前進マイグレーション）** か **PITR** になる。
- テストされない `down` を捨てることで得られるメリットが大きい：
  - マイグレーションファイルが **素の PostgreSQL `.sql` ファイル** になる（`-- +migrate Up/Down` のような独自記法不要、`psql -f` やエディタの SQL LSP がそのまま効く）。
  - PostgreSQL は DDL もトランザクション対応のため、1 ファイル = 1 トランザクションで安全に適用できる（`CREATE INDEX CONCURRENTLY` のみ `-- sqlql:no-transaction` でオプトアウト）。
  - ローカル開発時のやり直しは `sqlql db reset`（`db/schema.sql` からの再構築）で十分かつ確実。

### 5.2 管理対象による 2 レイヤー分離
SQLQL では **「データを持つ状態」** と **「データを持たないコード」** を分離して管理する。

| レイヤー | 管理対象 | 戦略 | コマンド |
|---|---|---|---|
| **状態（Tables / Data）** | テーブル・制約・インデックス・データ移行 | **Forward-only 生 SQL マイグレーション**（`db/migrations/YYYYMMDDHHMMSS_*.sql`）＋ `db/schema.sql` 自動ダンプ（人間・AI が読む唯一の真実） | `sqlql db migrate` |
| **コード（Functions / Grants / CDC）** | `CommandDSL` ストアドプロシージャ・`REVOKE/GRANT`・Views・CDC トリガー | **常に宣言的・冪等同期**（`CREATE OR REPLACE` + `sqlql_managed_functions` による旧シグネチャ cleanup） | `sqlql db sync` |

### 5.3 開発体験・モード別の拡張性
- **オプトイン `psqldef` 連携**:
  - 開発時に `db/schema.sql` を直接編集（人間 or AI）→ `sqlql db diff`（裏で `psqldef --dry-run` 等）で前進マイグレーション SQL を自動生成し、リネームや `CONCURRENTLY` をレビュー・修正してコミットする **「宣言的オーサリング＋命令的適用」** ワークフロー。
  - プロトタイプ用途向けに `psqldef` 直同期モードを選択可能にする余地も残す。
- **本番デプロイジョブ（`sqlql_migrator`）の統一**:
  - Standalone: `sqlql db migrate && sqlql db sync`
  - Rails Addon: `rails db:migrate && sqlql db sync`（`RubyCommand` のみなら `db sync` すら不要）

```text
db/
├── migrations/
│   ├── 202612040001_create_users.sql   # Forward-only の素の PostgreSQL SQL
│   └── 202612040002_add_orders.sql
├── schema.sql                          # 現在状態のダンプ（人間・AI 向け唯一の真実）
└── commands/                           # CommandDSL 定義（常に宣言的 db sync）
```

---

## 6. Next Steps（Phase 3 以降の候補）

1. **Phase 3A: `CommandDSL` & ストアド同期基盤**
   - `lib/sqlql/core/command_dsl.rb`（Spinelable、`matz/spinel` 実コンパイル通過まで確認）
   - `P0001`〜`P0099` ドメインエラーの `Adapters::Pg::Executor` 透過対応
   - `CommandDSL` 群の冪等デプロイヤ（`db sync` + `sqlql_managed_functions`）
2. **Phase 3B: Forward-only マイグレータ**
   - `db/migrations/*.sql` 適用エンジン（`sqlql_schema_migrations`、`-- sqlql:no-transaction` 対応、`schema.sql` ダンプ）
3. **Phase 3C: 認証基盤（`Principal` + Inbound/Outbound WIF）**
   - `lib/sqlql/core/principal.rb` & `trust_policy.rb`（Spinelable）
   - `lib/sqlql/adapters/auth/oidc.rb`（JWKS 検証）および `Adapters::Pg::IamTokenProvider`
4. **Phase 3D: Live Query（`EMIT CHANGES` + CDC）**
   - `pg_notify` / `pg_logical`（`pgoutput`）+ SSE ストリーミング
