# frozen_string_literal: true

require_relative "../test_helper"
require "openssl"
require "rack"
require "sqlql/adapters/http_signature"
require "sqlql/adapters/pg/replay_guard"

class HTTPSignatureReplayGuardTest < Test::Unit::TestCase
  HS = SQLQL::Adapters::HTTPSignature
  NOW = 1_800_000_000
  COMMAND_URI = "http://example.org/sqlql/commands/rename_user"

  def setup
    @now = NOW
    @key = HS::Key.new(keyid: "client-1", pkey: OpenSSL::PKey.generate_key("ED25519"))
  end

  def verification(nonce: "n-1", keyid: "client-1", valid_until: NOW + 330)
    HS::Verification.new(
      ok: true, reason: nil, label: "sqlql", keyid: keyid, algorithm: "ed25519", components: [],
      created: NOW, expires: nil, nonce: nonce, tag: nil, valid_until: valid_until
    )
  end

  def memory_guard(**)
    HS::MemoryReplayGuard.new(clock: -> { @now }, **)
  end

  def verifier(**)
    HS::Verifier.new(key_resolver: HS::StaticKeyResolver.new([@key]), clock: -> { @now }, **)
  end

  def signed_env(nonce: "n-1", **signer_options)
    unless nonce.nil?
      signer_options[:nonce_generator] = -> { nonce }
    end
    signer = HS::Signer.new(key: @key, clock: -> { NOW }, **signer_options)
    added = signer.sign_request(method: "POST", uri: COMMAND_URI, body: "{}")
    Rack::MockRequest.env_for(
      COMMAND_URI,
      :method => "POST", :input => "{}",
      "HTTP_CONTENT_DIGEST" => added["content-digest"],
      "HTTP_SIGNATURE_INPUT" => added["signature-input"],
      "HTTP_SIGNATURE" => added["signature"]
    )
  end

  def test_memory_guard_accepts_each_keyid_and_nonce_pair_once
    guard = memory_guard

    assert_true(guard.call(verification))
    assert_false(guard.call(verification))
    assert_true(guard.call(verification(nonce: "n-2")))
    assert_true(guard.call(verification(keyid: "client-2")))
  end

  def test_memory_guard_refuses_new_nonces_when_full_until_old_ones_expire
    guard = memory_guard(max_entries: 1)
    assert_true(guard.call(verification))

    @now = NOW + 330
    assert_equal(:replay_guard_full, assert_raise(HS::Error) { guard.call(verification(nonce: "n-2")) }.reason)
    assert_false(guard.call(verification))

    @now = NOW + 331
    assert_true(guard.call(verification(nonce: "n-2", valid_until: NOW + 700)))
  end

  def test_memory_guard_admits_one_of_many_concurrent_replays
    guard = memory_guard
    results = Array.new(16) { Thread.new { guard.call(verification) } }.map(&:value)

    assert_equal(1, results.count(true))
  end

  def test_memory_guard_validates_max_entries
    assert_raise(ArgumentError) { HS::MemoryReplayGuard.new(max_entries: 0) }
  end

  def test_verifier_requires_a_nonce_when_a_guard_is_configured
    guarded = verifier(replay_guard: memory_guard)

    assert_equal(:missing_nonce, guarded.verify_request(signed_env(nonce: nil)).reason)
    assert_equal(:missing_nonce, guarded.verify_request(signed_env(nonce: "")).reason)
  end

  data(
    "max age" => [{}, {}, NOW + 330],
    "custom max age" => [{}, { max_age_seconds: 1_000, clock_skew_seconds: 5 }, NOW + 1_005],
    "earlier expires" => [{ expires_in: 60 }, {}, NOW + 90],
    "later expires" => [{ expires_in: 9_000 }, {}, NOW + 330]
  )
  def test_replay_is_refused_for_exactly_as_long_as_the_signature_is_valid(data)
    signer_options, verifier_options, valid_until = data
    guarded = verifier(replay_guard: memory_guard, **verifier_options)
    env = signed_env(**signer_options)

    first = guarded.verify_request(env)
    assert_true(first.ok?)
    assert_equal(valid_until, first.valid_until)

    @now = valid_until
    assert_equal(:replayed, guarded.verify_request(env).reason)
    @now = valid_until + 1
    assert_includes(%i[stale expired], guarded.verify_request(env).reason)
  end

  class BrokenConnection
    attr_reader :closed

    def exec_params(*)
      raise PG::ConnectionBad, "server closed the connection"
    end

    def close
      @closed = true
    end
  end

  def test_pg_guard_fails_closed_and_reconnects_after_a_database_error
    connections = []
    guard = SQLQL::Adapters::Pg::ReplayGuard.new(
      connection_factory: -> { BrokenConnection.new.tap { |conn| connections << conn } }
    )
    guarded = verifier(replay_guard: guard)

    2.times { assert_equal(:replay_guard_unavailable, guarded.verify_request(signed_env).reason) }
    assert_equal([true, true], connections.map(&:closed))
  end

  def test_pg_guard_fails_closed_when_it_cannot_connect
    guard = SQLQL::Adapters::Pg::ReplayGuard.new(connection_factory: -> { raise PG::ConnectionBad, "refused" })

    assert_equal(:replay_guard_unavailable, verifier(replay_guard: guard).verify_request(signed_env).reason)
  end

  def test_pg_guard_rejects_unsafe_table_names
    ["nonces", "public.nonces; DROP TABLE x", 'public."n"', "a.b.c"].each do |table|
      assert_raise(ArgumentError) do
        SQLQL::Adapters::Pg::ReplayGuard.new(connection_factory: -> {}, table: table)
      end
    end
  end
end
