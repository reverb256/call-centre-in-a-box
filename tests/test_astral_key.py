import base64, hashlib, hmac, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "services"))
from astral_key.astral_key import (
    AstralKeyConfig, ConsentReceiptLedger, GuardianInviteLedger,
    accept_guardian_invite, assert_no_pii, authenticate_caller,
    authorize_agent_action, create_caller_challenge,
    create_guardian_invite, create_presentation_request,
    issue_consent_receipt, mint_agent_token, present_predicate,
    DEFAULT_KEM_ALGORITHM, DEFAULT_SIGNATURE_ALGORITHM,
    validate_algorithm, verify_agent_token, verify_caller_auth,
    verify_consent_receipt, verify_guardian_token, verify_presentation,
)

SECRET = b"synthetic-test-secret-0123456789"
NOW = 1700000000
AUDIENCE = "call-centre"
AGENT_SCOPE = "queue:read"
PURPOSE = "recording"


def config(**overrides):
    values = dict(
        issuer="https://identity.example.invalid",
        audience=AUDIENCE,
        agent_scopes=(AGENT_SCOPE, "consent:read", "audit:read"),
        consent_purposes=(PURPOSE, "newsletter"),
    )
    values.update(overrides)
    return AstralKeyConfig(**values)


def denied(fn):
    try:
        fn()
    except (PermissionError, ValueError):
        return True
    return False


def craft(typ, alg, claims):
    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    head = b64(json.dumps({"typ": typ, "alg": alg}, sort_keys=True).encode())
    body_claims = dict(claims)
    body_claims.update({"iss": "https://identity.example.invalid",
                        "aud": AUDIENCE, "iat": NOW, "exp": NOW + 600})
    body = b64(json.dumps(body_claims, sort_keys=True).encode())
    sig = b64(hmac.new(SECRET, f"{head}.{body}".encode(),
                       hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def test_config_from_env_parameterized():
    cfg = AstralKeyConfig.from_env({
        "ASTRAL_KEY_ISSUER": "https://identity.example.invalid",
        "ASTRAL_KEY_AUDIENCE": AUDIENCE,
        "ASTRAL_KEY_REQUIRE_PQ_HYBRID": "true",
        "ASTRAL_KEY_SIGNATURE_ALGORITHMS": "ML-DSA-65+Ed25519,ML-DSA-65+ES256",
        "ASTRAL_KEY_KEM_ALGORITHMS": "ML-KEM-768+X25519",
        "ASTRAL_KEY_AGENT_SCOPES": AGENT_SCOPE + ",consent:read",
        "ASTRAL_KEY_CONSENT_PURPOSES": PURPOSE,
        "ASTRAL_KEY_AGENT_TOKEN_TTL_SECONDS": "600",
    })
    assert cfg.audience == AUDIENCE and cfg.agent_token_ttl == 600
    assert AGENT_SCOPE in cfg.agent_scopes and PURPOSE in cfg.consent_purposes
    assert denied(lambda: AstralKeyConfig.from_env(
        {"ASTRAL_KEY_REQUIRE_PQ_HYBRID": "maybe"}))
    assert denied(lambda: AstralKeyConfig(
        issuer="http://identity.example.invalid"))
    assert denied(lambda: AstralKeyConfig(
        allowed_signature_algorithms=("Ed25519",)))


def test_pq_hybrid_fail_closed():
    cfg = config()
    # Canonical hybrid defaults, hybrid required unless explicitly off.
    assert cfg.require_pq_hybrid is True
    assert DEFAULT_SIGNATURE_ALGORITHM == "ML-DSA-65+Ed25519"
    assert DEFAULT_KEM_ALGORITHM == "ML-KEM-768+X25519"
    assert cfg.allowed_signature_algorithms == (DEFAULT_SIGNATURE_ALGORITHM,)
    assert cfg.allowed_kem_algorithms == (DEFAULT_KEM_ALGORITHM,)
    # A mixed allowed list cannot smuggle a downgrade past the default.
    assert denied(lambda: config(
        allowed_signature_algorithms=("ML-DSA-65+Ed25519", "Ed25519")))
    assert denied(lambda: config(
        allowed_kem_algorithms=("ML-KEM-768+X25519", "ML-KEM-768")))
    assert denied(lambda: validate_algorithm("kem", "ML-KEM-768", True))
    assert denied(lambda: validate_algorithm("signature", None, True))
    assert denied(lambda: validate_algorithm("kem", "", True))
    assert validate_algorithm("signature", "ML-DSA-65+Ed25519", True)
    assert validate_algorithm("kem", "ML-KEM-768+X25519", True)
    # Unknown identifiers always deny.
    assert denied(lambda: validate_algorithm("signature", "ROT13", False))
    assert denied(lambda: validate_algorithm("kem", "ML-KEM-999+X25519", True))
    # Classical-only and post-quantum-only deny when hybrid is required.
    assert denied(lambda: validate_algorithm("signature", "Ed25519", True))
    assert denied(lambda: validate_algorithm("signature", "ML-DSA-65", True))
    assert denied(lambda: validate_algorithm("kem", "X25519", True))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", [AGENT_SCOPE], algorithm="Ed25519", now=NOW))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", [AGENT_SCOPE],
        kem_algorithm="ML-KEM-768", now=NOW))
    # A correctly signed downgrade token still denies at verify time.
    downgraded = craft("agent-token", "Ed25519",
                       {"sub": "agent-1", "scopes": [AGENT_SCOPE],
                        "caps": {}, "epoch": 1})
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, downgraded, AGENT_SCOPE, now=NOW))
    pq_only = craft("agent-token", "ML-DSA-65",
                    {"sub": "agent-1", "scopes": [AGENT_SCOPE],
                     "caps": {}, "epoch": 1})
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, pq_only, AGENT_SCOPE, now=NOW))
    missing = craft("agent-token", None,
                    {"sub": "agent-1", "scopes": [AGENT_SCOPE],
                     "caps": {}, "epoch": 1})
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, missing, AGENT_SCOPE, now=NOW))
    unknown = craft("agent-token", "made-up-alg",
                    {"sub": "agent-1", "scopes": [AGENT_SCOPE],
                     "caps": {}, "epoch": 1})
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, unknown, AGENT_SCOPE, now=NOW))
    # Classical is allowed only when the operator explicitly turns the
    # hybrid requirement off and lists the identifier.
    relaxed = config(require_pq_hybrid=False,
                     allowed_signature_algorithms=("Ed25519",))
    token = mint_agent_token(SECRET, relaxed, "agent-1", [AGENT_SCOPE],
                             algorithm="Ed25519", now=NOW)
    assert verify_agent_token(SECRET, relaxed, token, AGENT_SCOPE, now=NOW)


def test_guardian_invite_single_use_and_scoped():
    cfg = config()
    ledger = GuardianInviteLedger()
    invite = create_guardian_invite(
        SECRET, cfg, "holder-1", "guardian-1",
        scopes=("guardian:approve", "guardian:recover"),
        required_guardians=2, total_guardians=3,
        kem_algorithm="ML-KEM-768+X25519", now=NOW, nonce="invite-nonce-1")
    # Register by the identifier inside the invite, as a service would
    # after issuing: decode claims without trusting them for auth.
    import base64 as b64mod
    claims = json.loads(b64mod.urlsafe_b64decode(
        invite.split(".")[1] + "=="))
    ledger.register(claims["invite_id"])
    assert denied(lambda: accept_guardian_invite(
        SECRET, cfg, invite, ledger, "guardian-2", now=NOW))
    token = accept_guardian_invite(SECRET, cfg, invite, ledger,
                                   "guardian-1", now=NOW)
    verified = verify_guardian_token(SECRET, cfg, token,
                                     "guardian:approve", now=NOW)
    assert verified["for_holder"] == "holder-1"
    assert verified["required_guardians"] == 2
    # Replay denies.
    assert denied(lambda: accept_guardian_invite(
        SECRET, cfg, invite, ledger, "guardian-1", now=NOW))
    # Scope escalation beyond guardian scopes denies at mint time.
    assert denied(lambda: create_guardian_invite(
        SECRET, cfg, "holder-1", "guardian-1", scopes=(AGENT_SCOPE,),
        now=NOW))
    # Revoked invite denies.
    ledger2 = GuardianInviteLedger()
    invite2 = create_guardian_invite(SECRET, cfg, "holder-1", "guardian-1",
                                     now=NOW, nonce="invite-nonce-2")
    claims2 = json.loads(b64mod.urlsafe_b64decode(
        invite2.split(".")[1] + "=="))
    ledger2.register(claims2["invite_id"])
    ledger2.revoke(claims2["invite_id"])
    assert denied(lambda: accept_guardian_invite(
        SECRET, cfg, invite2, ledger2, "guardian-1", now=NOW))


def test_predicate_presentation_binds_request():
    cfg = config()
    request = create_presentation_request(
        cfg, "verifier-1", "over_threshold", threshold=18,
        now=NOW, nonce="nonce-1")
    token = present_predicate(SECRET, cfg, "holder-1", request, True,
                              now=NOW)
    claims = verify_presentation(
        SECRET, cfg, token, request=request,
        expected_predicate="over_threshold", expected_threshold=18, now=NOW)
    assert claims["result"] is True and "birthdate" not in claims
    other = create_presentation_request(
        cfg, "verifier-1", "over_threshold", threshold=18,
        now=NOW, nonce="nonce-2")
    assert denied(lambda: verify_presentation(
        SECRET, cfg, token, request=other, now=NOW))
    assert denied(lambda: verify_presentation(
        SECRET, cfg, token, expected_threshold=21, now=NOW))
    refused = present_predicate(SECRET, cfg, "holder-1", request, False,
                                now=NOW)
    assert denied(lambda: verify_presentation(
        SECRET, cfg, refused, request=request, now=NOW))
    assert denied(lambda: create_presentation_request(
        cfg, "verifier-1", "exact_birthdate", now=NOW))


def test_consent_receipt_chain_and_revocation():
    cfg = config()
    ledger = ConsentReceiptLedger(SECRET, cfg)
    grant = issue_consent_receipt(
        SECRET, cfg, "holder-1", PURPOSE, True, "passkey", "2026-01",
        previous_receipt_hash=ledger.last_hash, now=NOW)
    claims = ledger.append(grant, now=NOW)
    assert ledger.is_granted("holder-1", PURPOSE, now=NOW)
    assert verify_consent_receipt(SECRET, cfg, grant,
                                  expected_purpose=PURPOSE, now=NOW)
    revoke = issue_consent_receipt(
        SECRET, cfg, "holder-1", PURPOSE, False, "passkey", "2026-01",
        previous_receipt_hash=ledger.last_hash, now=NOW + 10)
    ledger.append(revoke, now=NOW + 10)
    assert not ledger.is_granted("holder-1", PURPOSE, now=NOW + 10)
    # Broken chain link denies.
    orphan = issue_consent_receipt(
        SECRET, cfg, "holder-1", PURPOSE, True, "passkey", "2026-01",
        previous_receipt_hash="genesis", now=NOW + 20)
    assert denied(lambda: ledger.append(orphan, now=NOW + 20))
    # Unconfigured purpose denies at mint time.
    assert denied(lambda: issue_consent_receipt(
        SECRET, cfg, "holder-1", "sell_my_data", True, "passkey",
        "2026-01", now=NOW))
    assert claims["receipt_hash"] != "genesis"


def test_caller_auth_bound_to_call():
    cfg = config()
    challenge = create_caller_challenge(
        cfg, "call-1", required_predicate="account_holder",
        now=NOW, nonce="call-nonce-1")
    token = authenticate_caller(SECRET, cfg, "holder-1", challenge,
                                "passkey", predicate_result=True, now=NOW)
    claims = verify_caller_auth(SECRET, cfg, token, call_pseudonym="call-1",
                                challenge=challenge, now=NOW)
    assert claims["scopes"] == ["caller:session"]
    assert denied(lambda: verify_caller_auth(
        SECRET, cfg, token, call_pseudonym="call-2", now=NOW))
    # Caller ID and knowledge questions are not authentication.
    for method in ("caller_id", "knowledge_questions", "phone_number"):
        assert denied(lambda: authenticate_caller(
            SECRET, cfg, "holder-1", challenge, method,
            predicate_result=True, now=NOW))
    assert denied(lambda: authenticate_caller(
        SECRET, cfg, "holder-1", challenge, "passkey",
        predicate_result=False, now=NOW))


def test_scoped_agent_token_caps_and_epoch():
    cfg = config()
    token = mint_agent_token(
        SECRET, cfg, "agent-1", [AGENT_SCOPE],
        caps={"outbound_call": 2, "sms_send": 0},
        record_set_pseudonym="set-1",
        kem_algorithm="ML-KEM-768+X25519", now=NOW)
    claims = verify_agent_token(SECRET, cfg, token, AGENT_SCOPE,
                                current_epoch=1, now=NOW)
    assert authorize_agent_action(claims, "outbound_call", used=1)["allow"]
    assert not authorize_agent_action(claims, "outbound_call", used=2)["allow"]
    assert not authorize_agent_action(claims, "sms_send")["allow"]
    assert not authorize_agent_action(claims, "did_purchase")["allow"]
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, token, "consent:read", now=NOW))
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, token, AGENT_SCOPE, current_epoch=2, now=NOW))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", ["records:delete"], now=NOW))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", ["*"], now=NOW))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", ["agent:admin"], now=NOW))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", [AGENT_SCOPE], ttl=999999, now=NOW))
    # Cross-type use denies: an agent token is not a guardian token.
    assert denied(lambda: verify_guardian_token(
        SECRET, cfg, token, "guardian:approve", now=NOW))
    # Expiry denies.
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, token, AGENT_SCOPE, now=NOW + 100000))


def test_zero_knowledge_no_pii():
    cfg = config()
    assert denied(lambda: assert_no_pii({"profile": {"email": "x"}}))
    assert denied(lambda: assert_no_pii({"items": [{"birthdate": "x"}]}))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "person@example.invalid", [AGENT_SCOPE], now=NOW))
    assert denied(lambda: mint_agent_token(
        SECRET, cfg, "agent-1", [AGENT_SCOPE],
        caps={"email": 1}, now=NOW))
    # A correctly signed token carrying personal information still denies.
    dirty = craft("agent-token", "ML-DSA-65+Ed25519",
                  {"sub": "agent-1", "scopes": [AGENT_SCOPE], "caps": {},
                   "epoch": 1, "name": "Synthetic Person"})
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, dirty, AGENT_SCOPE, now=NOW))
    # Tampered signature denies.
    token = mint_agent_token(SECRET, cfg, "agent-1", [AGENT_SCOPE], now=NOW)
    head, body, sig = token.split(".")
    tampered = head + "." + body + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
    assert denied(lambda: verify_agent_token(
        SECRET, cfg, tampered, AGENT_SCOPE, now=NOW))
