# frozen_string_literal: true

require_relative "../test_helper"
require "rack"
require "sqlql/adapters/http_signature"

# Test keys and vectors come from RFC 9421 Appendix B. They MUST NOT be used
# for anything other than testing.
module HTTPSignatureRFCVectors
  ED25519_PUBLIC_PEM = <<~PEM
    -----BEGIN PUBLIC KEY-----
    MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=
    -----END PUBLIC KEY-----
  PEM

  ED25519_PRIVATE_PEM = <<~PEM
    -----BEGIN PRIVATE KEY-----
    MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
    -----END PRIVATE KEY-----
  PEM

  ED25519_JWK = {
    "kty" => "OKP",
    "crv" => "Ed25519",
    "kid" => "test-key-ed25519",
    "x" => "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
  }.freeze

  ECC_P256_PUBLIC_PEM = <<~PEM
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf
    w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
    -----END PUBLIC KEY-----
  PEM

  ECC_P256_PRIVATE_PEM = <<~PEM
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEIFKbhfNZfpDsW43+0+JjUr9K+bTeuxopu653+hBaXGA7oAoGCCqGSM49
    AwEHoUQDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lfw0EkjqF7xB4FivAxzic30tMM
    4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
    -----END EC PRIVATE KEY-----
  PEM

  ECC_P256_JWK = {
    "kty" => "EC",
    "crv" => "P-256",
    "kid" => "test-key-ecc-p256",
    "x" => "qIVYZVLCrPZHGHjP17CTW0_-D9Lfw0EkjqF7xB4FivA",
    "y" => "Mc4nN9LTDOBhfoUeg8Ye9WedFRhnZXZJA12Qp0zZ6F0"
  }.freeze

  REQUEST_BODY = '{"hello": "world"}'
  REQUEST_CONTENT_DIGEST =
    "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"

  RESPONSE_BODY = '{"message": "good dog"}'
  RESPONSE_CONTENT_DIGEST =
    "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:"

  CREATED = 1_618_884_473

  B26_SIGNATURE_INPUT =
    'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length")' \
    ';created=1618884473;keyid="test-key-ed25519"'
  B26_SIGNATURE =
    "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:"
  B26_SIGNATURE_BASE = <<~BASE.chomp
    "date": Tue, 20 Apr 2021 02:07:55 GMT
    "@method": POST
    "@path": /foo
    "@authority": example.com
    "content-type": application/json
    "content-length": 18
    "@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"
  BASE

  B24_SIGNATURE_INPUT =
    'sig-b24=("@status" "content-type" "content-digest" "content-length")' \
    ';created=1618884473;keyid="test-key-ecc-p256"'
  B24_SIGNATURE =
    "sig-b24=:wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==:"
  B24_SIGNATURE_BASE = <<~BASE.chomp
    "@status": 200
    "content-type": application/json
    "content-digest": #{RESPONSE_CONTENT_DIGEST}
    "content-length": 23
    "@signature-params": ("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256"
  BASE

  def rfc_request_env(overrides = {})
    Rack::MockRequest.env_for(
      "http://example.com/foo?param=Value&Pet=dog",
      {
        :method => "POST",
        :input => REQUEST_BODY,
        "HTTP_HOST" => "example.com",
        "HTTP_DATE" => "Tue, 20 Apr 2021 02:07:55 GMT",
        "CONTENT_TYPE" => "application/json",
        "HTTP_CONTENT_DIGEST" => REQUEST_CONTENT_DIGEST,
        "HTTP_SIGNATURE_INPUT" => B26_SIGNATURE_INPUT,
        "HTTP_SIGNATURE" => B26_SIGNATURE
      }.merge(overrides)
    )
  end

  def rfc_response_headers
    {
      "Date" => "Tue, 20 Apr 2021 02:07:56 GMT",
      "Content-Type" => "application/json",
      "Content-Digest" => RESPONSE_CONTENT_DIGEST,
      "Content-Length" => "23",
      "Signature-Input" => B24_SIGNATURE_INPUT,
      "Signature" => B24_SIGNATURE
    }
  end
end

class HTTPSignatureBaseTest < Test::Unit::TestCase
  include HTTPSignatureRFCVectors

  HS = SQLQL::Adapters::HTTPSignature

  def inner_list(dictionary, label)
    HS::StructuredFields.parse_dictionary(dictionary)[label]
  end

  def test_builds_rfc_b_2_6_request_signature_base
    message = HS::RackRequestMessage.new(rfc_request_env)

    assert_equal(B26_SIGNATURE_BASE, HS::SignatureBase.build(message, inner_list(B26_SIGNATURE_INPUT, "sig-b26")))
  end

  def test_builds_rfc_b_2_4_response_signature_base
    message = HS::ResponseMessage.new(status: 200, headers: rfc_response_headers)

    assert_equal(B24_SIGNATURE_BASE, HS::SignatureBase.build(message, inner_list(B24_SIGNATURE_INPUT, "sig-b24")))
  end

  def test_derived_request_components_from_rack_env
    env = Rack::MockRequest.env_for(
      "https://Example.COM:443/sqlql/commands/delete_user?x=1",
      method: "POST",
      "HTTP_HOST" => "Example.COM:443"
    )
    message = HS::RackRequestMessage.new(env)

    assert_equal("POST", message.component("@method"))
    assert_equal("example.com", message.component("@authority"))
    assert_equal("https", message.component("@scheme"))
    assert_equal("/sqlql/commands/delete_user", message.component("@path"))
    assert_equal("?x=1", message.component("@query"))
    assert_equal("/sqlql/commands/delete_user?x=1", message.component("@request-target"))
    assert_equal("https://example.com/sqlql/commands/delete_user?x=1", message.component("@target-uri"))
    assert_nil(message.component("@status"))
    assert_nil(message.component("x-missing"))
  end

  def test_rack_message_honors_authority_and_scheme_overrides_for_tls_terminating_proxies
    env = Rack::MockRequest.env_for("http://internal:8080/sqlql", method: "POST", "HTTP_HOST" => "internal:8080")
    message = HS::RackRequestMessage.new(env, authority: "api.example.com", scheme: "https")

    assert_equal("api.example.com", message.component("@authority"))
    assert_equal("https://api.example.com/sqlql", message.component("@target-uri"))
  end

  def test_client_request_message_matches_rack_message
    client = HS::RequestMessage.new(
      method: "post",
      uri: "https://Example.com/sqlql/commands/x",
      headers: { "Content-Type" => " application/json " }
    )

    assert_equal("POST", client.component("@method"))
    assert_equal("example.com", client.component("@authority"))
    assert_equal("/sqlql/commands/x", client.component("@path"))
    assert_equal("?", client.component("@query"))
    assert_equal("application/json", client.component("content-type"))
  end

  def test_rejects_missing_duplicate_and_parameterized_components
    message = HS::RackRequestMessage.new(rfc_request_env)

    assert_raise(HS::Error) do
      HS::SignatureBase.build(message, inner_list('s=("x-missing");created=1', "s"))
    end
    assert_raise(HS::Error) do
      HS::SignatureBase.build(message, inner_list('s=("@method" "@method");created=1', "s"))
    end
    assert_raise(HS::Error) do
      HS::SignatureBase.build(message, inner_list('s=("content-digest";sf);created=1', "s"))
    end
    assert_raise(HS::Error) do
      HS::SignatureBase.build(message, inner_list('s=("@query-param";name="Pet");created=1', "s"))
    end
    assert_raise(HS::Error) do
      HS::SignatureBase.build(message, inner_list('s=("@signature-params");created=1', "s"))
    end
    assert_raise(HS::Error) do
      HS::SignatureBase.build(message, inner_list('s=("Content-Type");created=1', "s"))
    end
  end
end

class HTTPSignatureKeyTest < Test::Unit::TestCase
  include HTTPSignatureRFCVectors

  HS = SQLQL::Adapters::HTTPSignature

  def b26_signature
    HS::StructuredFields.parse_dictionary(B26_SIGNATURE)["sig-b26"].value.bytes
  end

  def b24_signature
    HS::StructuredFields.parse_dictionary(B24_SIGNATURE)["sig-b24"].value.bytes
  end

  def test_ed25519_pem_key_verifies_rfc_vector
    key = HS::Key.from_pem(keyid: "test-key-ed25519", pem: ED25519_PUBLIC_PEM)

    assert_equal("ed25519", key.algorithm)
    assert_false(key.private?)
    assert_true(key.verify(b26_signature, B26_SIGNATURE_BASE))
    assert_false(key.verify(b26_signature, B26_SIGNATURE_BASE.sub("POST", "GET")))
  end

  def test_ed25519_signing_is_deterministic_and_matches_rfc_vector
    key = HS::Key.from_pem(keyid: "test-key-ed25519", pem: ED25519_PRIVATE_PEM)

    assert_true(key.private?)
    assert_equal(b26_signature, key.sign(B26_SIGNATURE_BASE))
  end

  def test_ed25519_jwk_key_verifies_rfc_vector
    key = HS::Key.from_jwk(ED25519_JWK)

    assert_equal("test-key-ed25519", key.keyid)
    assert_equal("ed25519", key.algorithm)
    assert_true(key.verify(b26_signature, B26_SIGNATURE_BASE))
  end

  def test_ecdsa_p256_keys_verify_rfc_vector
    pem_key = HS::Key.from_pem(keyid: "test-key-ecc-p256", pem: ECC_P256_PUBLIC_PEM)
    jwk_key = HS::Key.from_jwk(ECC_P256_JWK)

    assert_equal("ecdsa-p256-sha256", pem_key.algorithm)
    assert_equal("ecdsa-p256-sha256", jwk_key.algorithm)
    assert_true(pem_key.verify(b24_signature, B24_SIGNATURE_BASE))
    assert_true(jwk_key.verify(b24_signature, B24_SIGNATURE_BASE))
    assert_false(pem_key.verify(b24_signature, B24_SIGNATURE_BASE.sub("200", "500")))
  end

  def test_ecdsa_p256_signature_is_fixed_width_and_round_trips
    key = HS::Key.from_pem(keyid: "test-key-ecc-p256", pem: ECC_P256_PRIVATE_PEM)
    signature = key.sign("payload")

    assert_equal(64, signature.bytesize)
    assert_true(key.verify(signature, "payload"))
    assert_false(key.verify(signature.byteslice(0, 63), "payload"))
  end

  def test_public_key_cannot_sign
    key = HS::Key.from_pem(keyid: "k", pem: ED25519_PUBLIC_PEM)

    assert_raise(HS::Error) { key.sign("payload") }
  end

  def test_rejects_unsupported_key_types
    rsa = OpenSSL::PKey::RSA.generate(2048)
    p384 = OpenSSL::PKey::EC.generate("secp384r1")

    assert_raise(HS::Error) { HS::Key.from_pem(keyid: "k", pem: rsa.public_to_pem) }
    assert_raise(HS::Error) { HS::Key.from_pem(keyid: "k", pem: p384.public_to_pem) }
    assert_raise(HS::Error) { HS::Key.from_pem(keyid: "k", pem: "not a key") }
    assert_raise(HS::Error) { HS::Key.from_jwk({ "kty" => "RSA", "kid" => "k", "n" => "AQAB", "e" => "AQAB" }) }
    assert_raise(HS::Error) { HS::Key.from_jwk(ED25519_JWK.merge("kid" => nil)) }
  end
end

class HTTPSignatureContentDigestTest < Test::Unit::TestCase
  include HTTPSignatureRFCVectors

  CD = SQLQL::Adapters::HTTPSignature::ContentDigest

  def test_matches_rfc_request_digest
    assert_true(CD.match?(REQUEST_CONTENT_DIGEST, REQUEST_BODY))
    assert_false(CD.match?(REQUEST_CONTENT_DIGEST, REQUEST_BODY + " "))
  end

  def test_builds_sha_256_digest_by_default
    value = CD.build("hello")

    assert_equal("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:", value)
    assert_true(CD.match?(value, "hello"))
  end

  def test_requires_every_supported_digest_to_match
    good = CD.build("hello")
    bad = CD.build("other", algorithm: "sha-512")

    assert_false(CD.match?("#{good}, #{bad}", "hello"))
  end

  def test_rejects_when_no_supported_algorithm_is_present_or_field_is_malformed
    assert_false(CD.match?("md5=:XUFAKrxLKna5cZ2REBfFkg==:", "hello"))
    assert_false(CD.match?("sha-256=notbytes", "hello"))
    assert_false(CD.match?(nil, "hello"))
  end
end

class HTTPSignatureVerifierTest < Test::Unit::TestCase
  include HTTPSignatureRFCVectors

  HS = SQLQL::Adapters::HTTPSignature
  NOW = CREATED + 10
  URI_FOR_SIGNING = "https://api.example.com/sqlql/commands/delete_user"

  def setup
    @ed_key = HS::Key.from_pem(keyid: "test-key-ed25519", pem: ED25519_PRIVATE_PEM)
    @ec_key = HS::Key.from_pem(keyid: "test-key-ecc-p256", pem: ECC_P256_PRIVATE_PEM)
    @resolver = HS::StaticKeyResolver.new(
      [
        HS::Key.from_pem(keyid: "test-key-ed25519", pem: ED25519_PUBLIC_PEM),
        HS::Key.from_pem(keyid: "test-key-ecc-p256", pem: ECC_P256_PUBLIC_PEM)
      ]
    )
  end

  def verifier(**options)
    HS::Verifier.new(key_resolver: @resolver, clock: -> { NOW }, **options)
  end

  def rfc_verifier(**options)
    verifier(required_components: %w[@method @path @authority], **options)
  end

  def signer(key: @ed_key, **options)
    HS::Signer.new(key: key, clock: -> { NOW }, **options)
  end

  # Signs a Command request the way a client would and returns the Rack env
  # the server would see.
  def signed_env(body: '{"args":{"user_id":1}}', headers: { "Content-Type" => "application/json" }, signer: self.signer,
                 components: nil, env_overrides: {})
    sign_options = { method: "POST", uri: URI_FOR_SIGNING, headers: headers, body: body }
    sign_options[:components] = components unless components.nil?
    signature_headers = signer.sign_request(**sign_options)

    rack_headers = headers.merge(signature_headers).to_h do |name, value|
      rack_name = name.upcase.tr("-", "_")
      [%w[CONTENT_TYPE CONTENT_LENGTH].include?(rack_name) ? rack_name : "HTTP_#{rack_name}", value]
    end
    Rack::MockRequest.env_for(
      URI_FOR_SIGNING,
      { :method => "POST", :input => body, "HTTP_HOST" => "api.example.com" }.merge(rack_headers).merge(env_overrides)
    )
  end

  def test_verifies_rfc_b_2_6_request
    result = rfc_verifier.verify_request(rfc_request_env)

    assert_true(result.ok?)
    assert_nil(result.reason)
    assert_equal("sig-b26", result.label)
    assert_equal("test-key-ed25519", result.keyid)
    assert_equal("ed25519", result.algorithm)
    assert_equal(%w[date @method @path @authority content-type content-length], result.components)
    assert_equal(CREATED, result.created)
  end

  def test_rejects_tampered_request
    result = rfc_verifier.verify_request(rfc_request_env("PATH_INFO" => "/bar"))

    assert_false(result.ok?)
    assert_equal(:signature_mismatch, result.reason)
  end

  def test_rejects_missing_signature_headers
    env = rfc_request_env
    env.delete("HTTP_SIGNATURE")

    assert_equal(:missing_signature, rfc_verifier.verify_request(env).reason)
    assert_equal(:missing_signature, rfc_verifier.verify_request(Rack::MockRequest.env_for("/")).reason)
  end

  def test_rejects_malformed_signature_fields
    assert_equal(:malformed, rfc_verifier.verify_request(rfc_request_env("HTTP_SIGNATURE_INPUT" => "sig-b26=(")).reason)
    assert_equal(:malformed, rfc_verifier.verify_request(rfc_request_env("HTTP_SIGNATURE" => "sig-b26=1")).reason)
    assert_equal(
      :malformed,
      rfc_verifier.verify_request(rfc_request_env("HTTP_SIGNATURE_INPUT" => "sig-b26=1")).reason
    )
  end

  def test_rejects_unknown_key
    resolver = HS::StaticKeyResolver.new([])
    result = HS::Verifier.new(
      key_resolver: resolver, clock: -> { NOW }, required_components: %w[@method]
    ).verify_request(rfc_request_env)

    assert_equal(:unknown_key, result.reason)
  end

  def test_rejects_stale_and_future_signatures
    stale = rfc_verifier(clock: -> { CREATED + 331 }).verify_request(rfc_request_env)
    edge = rfc_verifier(clock: -> { CREATED + 330 }).verify_request(rfc_request_env)
    future = rfc_verifier(clock: -> { CREATED - 31 }).verify_request(rfc_request_env)

    assert_equal(:stale, stale.reason)
    assert_true(edge.ok?)
    assert_equal(:not_yet_valid, future.reason)
  end

  def test_rejects_expired_signature
    env = signed_env(signer: signer(expires_in: 60))

    assert_true(verifier.verify_request(env).ok?)
    assert_equal(:expired, verifier(clock: -> { NOW + 91 }).verify_request(env).reason)
  end

  def test_requires_created_and_keyid_parameters
    no_created = rfc_request_env("HTTP_SIGNATURE_INPUT" => 'sig-b26=("@method");keyid="test-key-ed25519"')
    no_keyid = rfc_request_env("HTTP_SIGNATURE_INPUT" => 'sig-b26=("@method");created=1618884473')
    bad_created = rfc_request_env(
      "HTTP_SIGNATURE_INPUT" => 'sig-b26=("@method");created="now";keyid="test-key-ed25519"'
    )

    assert_equal(:missing_parameter, rfc_verifier.verify_request(no_created).reason)
    assert_equal(:missing_parameter, rfc_verifier.verify_request(no_keyid).reason)
    assert_equal(:missing_parameter, rfc_verifier.verify_request(bad_created).reason)
  end

  def test_default_policy_requires_method_authority_path_and_content_digest
    result = verifier.verify_request(rfc_request_env)

    assert_equal(:insufficient_coverage, result.reason)
    assert_true(verifier.verify_request(signed_env).ok?)
  end

  def test_requires_authorization_to_be_covered_when_present
    headers = { "Content-Type" => "application/json", "Authorization" => "Bearer token-1" }
    bound = signed_env(headers: headers)
    unbound = signed_env(headers: headers, components: %w[@method @authority @path content-digest])

    result = verifier.verify_request(bound)
    assert_true(result.ok?)
    assert_include(result.components, "authorization")
    assert_equal(:insufficient_coverage, verifier.verify_request(unbound).reason)
    assert_true(verifier(bind_authorization: false).verify_request(unbound).ok?)
  end

  def test_signature_cannot_be_replayed_with_another_bearer_token
    env = signed_env(headers: { "Content-Type" => "application/json", "Authorization" => "Bearer token-1" })
    env["HTTP_AUTHORIZATION"] = "Bearer token-2"

    assert_equal(:signature_mismatch, verifier.verify_request(env).reason)
  end

  def test_rejects_body_that_does_not_match_covered_content_digest
    env = signed_env
    env["rack.input"] = StringIO.new('{"args":{"user_id":2}}')

    assert_equal(:content_digest_mismatch, verifier.verify_request(env).reason)
  end

  def test_leaves_request_body_readable_after_verification
    env = signed_env

    assert_true(verifier.verify_request(env).ok?)
    assert_equal('{"args":{"user_id":1}}', env["rack.input"].read)
  end

  def test_rejects_algorithm_parameter_that_disagrees_with_key
    env = rfc_request_env(
      "HTTP_SIGNATURE_INPUT" => B26_SIGNATURE_INPUT + ';alg="ecdsa-p256-sha256"'
    )

    assert_equal(:algorithm_mismatch, rfc_verifier.verify_request(env).reason)
  end

  def test_accepts_matching_algorithm_parameter
    env = signed_env(signer: signer(include_alg: true))

    assert_match(/;alg="ed25519"/, env["HTTP_SIGNATURE_INPUT"])
    assert_true(verifier.verify_request(env).ok?)
  end

  def test_rejects_unsupported_component_parameters
    env = rfc_request_env(
      "HTTP_SIGNATURE_INPUT" =>
        'sig-b26=("@method" "@path" "@authority" "content-digest";sf);created=1618884473;keyid="test-key-ed25519"'
    )

    assert_equal(:unsupported_component, rfc_verifier.verify_request(env).reason)
  end

  def test_enforces_required_tag
    tagged = signed_env(signer: signer(tag: "sqlql"))
    other = signed_env(signer: signer(tag: "other-app"))
    untagged = signed_env

    assert_true(verifier(required_tag: "sqlql").verify_request(tagged).ok?)
    assert_equal("sqlql", verifier(required_tag: "sqlql").verify_request(tagged).tag)
    assert_equal(:tag_mismatch, verifier(required_tag: "sqlql").verify_request(other).reason)
    assert_equal(:tag_mismatch, verifier(required_tag: "sqlql").verify_request(untagged).reason)
  end

  def test_replay_guard_sees_verified_signatures_only_and_can_reject
    seen = []
    guard = lambda do |verification|
      fresh = !seen.include?(verification.nonce)
      seen << verification.nonce
      fresh
    end
    env = signed_env(signer: signer(nonce_generator: -> { "nonce-1" }))
    guarded = verifier(replay_guard: guard)

    assert_equal(:signature_mismatch, guarded.verify_request(env.merge("REQUEST_METHOD" => "PUT")).reason)
    assert_equal([], seen)
    assert_true(guarded.verify_request(env).ok?)
    assert_equal(:replayed, guarded.verify_request(env).reason)
  end

  def test_accepts_any_label_that_fully_verifies
    env = signed_env
    env["HTTP_SIGNATURE_INPUT"] =
      "proxy=(\"@method\");created=#{NOW};keyid=\"unknown\", #{env['HTTP_SIGNATURE_INPUT']}"
    env["HTTP_SIGNATURE"] = "proxy=:AAAA:, #{env['HTTP_SIGNATURE']}"

    result = verifier.verify_request(env)
    assert_true(result.ok?)
    assert_equal("sqlql", result.label)
  end

  def test_bounds_number_of_signatures_examined
    env = signed_env
    decoys = (1..4).map { |i| "d#{i}=(\"@method\");created=#{NOW};keyid=\"unknown\"" }.join(", ")
    env["HTTP_SIGNATURE_INPUT"] = "#{decoys}, #{env['HTTP_SIGNATURE_INPUT']}"
    env["HTTP_SIGNATURE"] = "#{(1..4).map { |i| "d#{i}=:AAAA:" }.join(', ')}, #{env['HTTP_SIGNATURE']}"

    assert_equal(:too_many_signatures, verifier.verify_request(env).reason)
  end

  def test_ecdsa_request_round_trip
    env = signed_env(signer: signer(key: @ec_key))

    result = verifier.verify_request(env)
    assert_true(result.ok?)
    assert_equal("ecdsa-p256-sha256", result.algorithm)
  end

  def test_verifies_rfc_b_2_4_response
    result = verifier(required_components: %w[@status content-digest]).verify_response(
      status: 200, headers: rfc_response_headers, body: RESPONSE_BODY
    )

    assert_true(result.ok?)
    assert_equal("test-key-ecc-p256", result.keyid)
  end

  def test_rejects_response_with_tampered_status_or_body
    v = verifier(required_components: %w[@status content-digest])

    assert_equal(
      :signature_mismatch,
      v.verify_response(status: 500, headers: rfc_response_headers, body: RESPONSE_BODY).reason
    )
    assert_equal(
      :content_digest_mismatch,
      v.verify_response(status: 200, headers: rfc_response_headers, body: "[]").reason
    )
  end

  def test_signed_response_round_trip
    headers = { "content-type" => "application/json; charset=utf-8", "x-request-id" => "req-1" }
    body = '[{"id":1}]'
    added = signer(key: @ec_key, tag: "sqlql").sign_response(status: 200, headers: headers, body: body)

    assert_equal(%w[content-digest signature signature-input], added.keys.sort)
    result = verifier(required_components: HS::DEFAULT_RESPONSE_COMPONENTS, required_tag: "sqlql").verify_response(
      status: 200, headers: headers.merge(added), body: body
    )
    assert_true(result.ok?)
    assert_equal(%w[@status content-type content-digest], result.components)
  end

  def test_signer_requires_private_key_and_existing_components
    public_key = HS::Key.from_pem(keyid: "k", pem: ED25519_PUBLIC_PEM)

    assert_raise(HS::Error) { HS::Signer.new(key: public_key) }
    assert_raise(HS::Error) do
      signer.sign_request(method: "POST", uri: URI_FOR_SIGNING, headers: {}, components: %w[@method x-missing])
    end
  end
end
