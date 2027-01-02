# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "sqlql/adapters/auth/jwks"

class AuthJwksTest < Test::Unit::TestCase
  JWK = SQLQL::Adapters::Auth::JWK
  JWKSStore = SQLQL::Adapters::Auth::JWKSStore

  def test_jwk_key_roundtrip_sign_and_verify_for_rs256_es256_and_eddsa
    %w[RS256 ES256 EdDSA].each do |alg|
      key = JWK::Key.generate(alg, kid: "k-#{alg.downcase}")
      assert_true(key.private?)
      assert_equal(alg, key.effective_alg)

      pub_jwk = key.to_public_jwk
      assert_equal("sig", pub_jwk["use"])
      assert_equal(alg, pub_jwk["alg"])
      assert_equal("k-#{alg.downcase}", pub_jwk["kid"])
      # Private material must never leak into public JWK
      %w[d p q dp dq qi].each do |secret_field|
        assert_false(pub_jwk.key?(secret_field), "public JWK leaked #{secret_field} for #{alg}")
      end

      loaded = JWK::Key.from_jwk(pub_jwk)
      assert_not_nil(loaded)
      assert_false(loaded.private?)
      assert_true(loaded.matches_alg?(alg))

      sig = key.sign("header.payload")
      assert_true(loaded.verify("header.payload", sig), "verification failed for #{alg}")
      assert_false(loaded.verify("header.tampered", sig), "tampered payload passed for #{alg}")
    end
  end

  def test_jwk_rejects_unsupported_algorithms_curves_and_non_sig_uses
    ed = JWK::Key.generate("EdDSA", kid: "ed1")
    jwk = ed.to_public_jwk

    assert_nil(JWK::Key.from_jwk(jwk.merge("use" => "enc")))
    assert_nil(JWK::Key.from_jwk(jwk.merge("alg" => "HS256")))
    assert_nil(JWK::Key.from_jwk(jwk.merge("alg" => "none")))
    assert_nil(JWK::Key.from_jwk(jwk.merge("alg" => "ES256")))
    assert_nil(JWK::Key.from_jwk(jwk.merge("crv" => "Ed448")))
    assert_nil(JWK::Key.from_jwk({ "kty" => "oct", "k" => "c2VjcmV0", "alg" => "HS256" }))
    assert_nil(JWK::Key.from_jwk({ "kty" => "EC", "crv" => "P-384", "x" => "AA", "y" => "BB" }))

    loaded = JWK::Key.from_jwk(jwk)
    assert_false(loaded.matches_alg?("RS256"))
    assert_false(loaded.matches_alg?("ES256"))
    assert_false(loaded.matches_alg?("none"))
  end

  def test_jwks_store_oidc_discovery_and_strict_issuer_validation
    key = JWK::Key.generate("ES256", kid: "idp-k1")
    requested_urls = []

    http_getter = lambda do |url|
      requested_urls << url
      case url
      when "https://idp.example.com/.well-known/openid-configuration"
        JSON.generate({
          "issuer" => "https://idp.example.com",
          "jwks_uri" => "https://idp.example.com/oauth2/jwks"
        })
      when "https://idp.example.com/oauth2/jwks"
        JSON.generate({ "keys" => [key.to_public_jwk] })
      when "https://evil.example.com/.well-known/openid-configuration"
        JSON.generate({
          "issuer" => "https://different-issuer.example.com",
          "jwks_uri" => "https://evil.example.com/jwks"
        })
      end
    end

    store = JWKSStore.new(
      issuer: "https://idp.example.com",
      discover: true,
      http_getter: http_getter
    )

    found = store.find_key(kid: "idp-k1", alg: "ES256")
    assert_not_nil(found)
    assert_equal("idp-k1", found.kid)
    assert_equal(
      [
        "https://idp.example.com/.well-known/openid-configuration",
        "https://idp.example.com/oauth2/jwks"
      ],
      requested_urls
    )

    # Mismatched issuer in discovery document MUST fail closed
    mismatched = JWKSStore.new(
      issuer: "https://evil.example.com",
      discover: true,
      http_getter: http_getter
    )
    assert_nil(mismatched.find_key(kid: "idp-k1", alg: "ES256"))
  end

  def test_jwks_store_enforces_https_by_default
    key = JWK::Key.generate("EdDSA", kid: "local-1")
    called = 0
    getter = lambda do |_url|
      called += 1
      JSON.generate({ "keys" => [key.to_public_jwk] })
    end

    strict_store = JWKSStore.new(jwks_uri: "http://localhost:9292/jwks.json", http_getter: getter)
    assert_nil(strict_store.find_key(kid: "local-1", alg: "EdDSA"))
    assert_equal(0, called)

    dev_store = JWKSStore.new(
      jwks_uri: "http://localhost:9292/jwks.json",
      allow_insecure_http: true,
      http_getter: getter
    )
    assert_not_nil(dev_store.find_key(kid: "local-1", alg: "EdDSA"))
    assert_equal(1, called)
  end

  def test_jwks_store_rotates_on_unknown_kid_with_cooldown_and_preserves_cache_on_transient_failure
    now = 1_700_000_000
    k1 = JWK::Key.generate("EdDSA", kid: "k1")
    k2 = JWK::Key.generate("EdDSA", kid: "k2")
    active_keys = [k1]
    fail_next = false
    fetches = 0

    store = JWKSStore.new(
      jwks_provider: lambda do
        fetches += 1
        return nil if fail_next

        { "keys" => active_keys.map(&:to_public_jwk) }
      end,
      ttl_seconds: 300,
      min_refresh_interval_seconds: 30,
      clock: -> { now }
    )

    assert_not_nil(store.find_key(kid: "k1", alg: "EdDSA"))
    assert_equal(1, fetches)

    # Rotate keys on IdP, but within cooldown (10s < 30s) unknown kid does not trigger refetch
    active_keys = [k1, k2]
    now += 10
    assert_nil(store.find_key(kid: "k2", alg: "EdDSA"))
    assert_equal(1, fetches)

    # Once cooldown passes (30s total), unknown kid triggers a forced refresh
    now += 25
    assert_not_nil(store.find_key(kid: "k2", alg: "EdDSA"))
    assert_equal(2, fetches)

    # Transient failure on unknown kid refresh preserves existing valid cache
    now += 40
    fail_next = true
    assert_nil(store.find_key(kid: "unknown-k3", alg: "EdDSA"))
    assert_equal(3, fetches)
    assert_not_nil(store.find_key(kid: "k2", alg: "EdDSA"))
    assert_equal(3, fetches)
  end

  def test_jwks_store_keeps_last_good_keys_through_an_outage_until_max_stale
    now = 1_700_000_000
    key = JWK::Key.generate("EdDSA", kid: "k1")
    good = JSON.generate({ "keys" => [key.to_public_jwk] })
    failures = {
      "connection failure" => -> { raise Errno::ECONNREFUSED },
      "malformed response" => -> { raise Net::HTTPBadResponse, "wrong status line" },
      "200 without keys" => -> { '{"error":"temporarily_unavailable"}' }
    }

    failures.each do |name, failure|
      now = 1_700_000_000
      respond = -> { good }
      fetches = 0
      store = JWKSStore.new(
        jwks_uri: "https://idp.example.com/jwks.json",
        http_getter: lambda do |_url|
          fetches += 1
          respond.call
        end,
        ttl_seconds: 300,
        min_refresh_interval_seconds: 30,
        max_stale_seconds: 600,
        clock: -> { now }
      )
      assert_not_nil(store.find_key(kid: "k1"), name)

      # An unknown kid forces a refresh within the TTL; its failure is harmless.
      respond = failure
      now += 60
      assert_nil(store.find_key(kid: "unknown"), name)
      assert_not_nil(store.find_key(kid: "k1"), name)
      assert_equal(2, fetches, name)

      # TTL expired: the last good keys still work, and retries are spaced out.
      now += 241
      assert_not_nil(store.find_key(kid: "k1"), name)
      assert_equal(1, store.find_keys(kid: nil).length, name)
      assert_equal(3, fetches, name)

      # Recovery is picked up at the next retry.
      respond = -> { good }
      now += 30
      assert_not_nil(store.find_key(kid: "k1"), name)
      assert_equal(4, fetches, name)

      # Past TTL + max_stale_seconds the store fails closed.
      respond = failure
      now += 900
      assert_nil(store.find_key(kid: "k1"), name)
    end
  end

  def test_jwks_store_retries_soon_when_it_never_had_keys
    now = 1_700_000_000
    key = JWK::Key.generate("EdDSA", kid: "k1")
    document = nil
    store = JWKSStore.new(jwks_provider: -> { document }, clock: -> { now })
    assert_nil(store.find_key(kid: "k1"))

    document = { "keys" => [key.to_public_jwk] }
    assert_nil(store.find_key(kid: "k1"))
    now += JWKSStore::EMPTY_RETRY_SECONDS
    assert_not_nil(store.find_key(kid: "k1"))
  end

  def test_jwks_store_rejects_oversized_response
    oversized = "a" * (JWKSStore::MAX_RESPONSE_BYTES + 1)
    store = JWKSStore.new(
      jwks_uri: "https://idp.example.com/jwks.json",
      http_getter: ->(_url) { oversized }
    )
    assert_equal([], store.keys)
  end
end
