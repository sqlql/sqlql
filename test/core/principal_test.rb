# frozen_string_literal: true

require_relative "../test_helper"
require "sqlql/adapters/pg_query/parser"

class CorePrincipalAndTrustPolicyTest < Test::Unit::TestCase
  def test_trust_policy_resolves_github_actions_and_google_cloud_wif_claims_to_principal
    policy = SQLQL::Core::TrustPolicy.new(
      rules: [
        SQLQL::Core::TrustRule.new(
          issuer: "https://token.actions.githubusercontent.com",
          audience: "https://sqlql.example.com",
          match: { "repository" => "acme/app", "ref" => "refs/heads/main" },
          role: "ci_analyst",
          actor_claim: "sub",
          actor_prefix: "wif:github:",
          context_claims: { repo: "repository" },
          auth_method: :wif
        ),
        SQLQL::Core::TrustRule.new(
          issuer: "https://accounts.google.com",
          audience: "https://sqlql.example.com",
          match: { "email" => "cs-agent@acme.iam.gserviceaccount.com", "email_verified" => true },
          role: "support",
          actor_claim: "email",
          actor_prefix: "wif:google_cloud:",
          context_claims: { tenant_id: "tenant_id" },
          acting_for_claim: "acting_for",
          auth_method: :wif
        )
      ]
    )

    gh_claims = SQLQL::Core::VerifiedClaims.new(
      issuer: "https://token.actions.githubusercontent.com",
      subject: "repo:acme/app:ref:refs/heads/main",
      audience: "https://sqlql.example.com",
      claims: {
        "sub" => "repo:acme/app:ref:refs/heads/main",
        "repository" => "acme/app",
        "ref" => "refs/heads/main"
      }
    )

    gh_principal = policy.resolve(gh_claims)
    assert_not_nil(gh_principal)
    assert_equal("wif:github:repo:acme/app:ref:refs/heads/main", gh_principal.actor)
    assert_equal("ci_analyst", gh_principal.role)
    assert_equal({ repo: "acme/app" }, gh_principal.context)
    assert_equal(:wif, gh_principal.auth_method)
    assert_false(gh_principal.anonymous?)

    # Wrong branch must not match
    wrong_branch = SQLQL::Core::VerifiedClaims.new(
      issuer: "https://token.actions.githubusercontent.com",
      subject: "repo:acme/app:ref:refs/heads/feature",
      audience: "https://sqlql.example.com",
      claims: { "sub" => "x", "repository" => "acme/app", "ref" => "refs/heads/feature" }
    )
    assert_nil(policy.resolve(wrong_branch))

    # Google Cloud agent with array audience and acting_for
    gc_claims = SQLQL::Core::VerifiedClaims.new(
      issuer: "https://accounts.google.com",
      subject: "12345",
      audience: ["https://other.example.com", "https://sqlql.example.com"],
      claims: {
        "email" => "cs-agent@acme.iam.gserviceaccount.com",
        "email_verified" => true,
        "tenant_id" => 7,
        "acting_for" => "user:42"
      }
    )
    gc_principal = policy.resolve(gc_claims)
    assert_equal("wif:google_cloud:cs-agent@acme.iam.gserviceaccount.com", gc_principal.actor)
    assert_equal("support", gc_principal.role)
    assert_equal({ tenant_id: 7 }, gc_principal.context)
    assert_equal("user:42", gc_principal.acting_for)
  end

  def test_separate_approver_confirmation_prevents_agent_self_approval
    deleted = []
    spec = SQLQL::Core::CommandSpec.new(
      name: :purge_tenant,
      args: [SQLQL::Core::ArgSpec.new(name: :tenant_id, type: :integer)],
      allowed_roles: %w[agent_admin human_admin],
      requires_confirmation: true,
      separate_approver: true,
      approver_roles: %w[human_admin],
      handler: SQLQL::Core::RubyCommand.new do |args, _ctx|
        deleted << args["tenant_id"]
        { "purged" => args["tenant_id"] }
      end
    )

    executor = Object.new
    def executor.execute(_sql)
      []
    end

    engine = SQLQL::Core::Engine.new(
      schema: SQLQL::Core::Schema.new(tables: []),
      parser: SQLQL::Adapters::PgQuery::Parser.new,
      executor: executor,
      command_registry: SQLQL::Core::CommandRegistry.new(commands: [spec])
    )

    agent = SQLQL::Core::Principal.new(actor: "agent:ops-bot", role: "agent_admin", auth_method: :wif)
    step1 = engine.execute_command(
      SQLQL::Core::CommandRequest.new(name: "purge_tenant", args: { "tenant_id" => 9 }, principal: agent, why: "offboarding")
    )
    assert_equal(202, step1.status)
    token = step1.confirmation_token

    # Agent tries to execute directly with token before human approval -> rejected
    unapproved = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "purge_tenant",
        args: { "tenant_id" => 9 },
        principal: agent,
        why: "offboarding",
        confirmation_token: token
      )
    )
    assert_equal(400, unapproved.status)
    assert_match(/separate approver/, unapproved.error)
    assert_empty(deleted)

    # Agent tries to self-approve -> rejected
    self_approve = engine.approve_command(token: token, approver: "agent:ops-bot", approver_role: "human_admin")
    assert_false(self_approve.valid?)

    # Wrong approver role -> rejected
    wrong_role = engine.approve_command(token: token, approver: "human:intern", approver_role: "support")
    assert_false(wrong_role.valid?)

    # Human admin approves -> agent can now execute
    human_ok = engine.approve_command(token: token, approver: "human:alice", approver_role: "human_admin")
    assert_true(human_ok.valid?)

    step2 = engine.execute_command(
      SQLQL::Core::CommandRequest.new(
        name: "purge_tenant",
        args: { "tenant_id" => 9 },
        principal: agent,
        why: "offboarding",
        confirmation_token: token
      )
    )
    assert_equal(200, step2.status)
    assert_equal([9], deleted)
  end
end
