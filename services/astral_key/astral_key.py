"""Astral Key proliferation integration, reference shapes.

One vendored module, copied unchanged into each participating service.
Services differ only by parameterized configuration: issuer, audience,
agent scopes, consent purposes, lifetimes, and algorithm policy. That is
the proliferation model: same shapes everywhere, no service-specific
values in code, no personal information in any artefact.

Covered shapes:
- guardian invite: single-use, scoped, expiring, pseudonyms only
- predicate presentation: result and threshold, never the input
- consent receipt: signed, hash-chained, revocable by a later receipt
- caller authentication: passkey or guardian approval bound to one call,
  never caller ID, a phone number, or knowledge questions
- scoped agent tokens: least-privilege scopes, caps, epoch revocation
- zero-knowledge hygiene: personal-information claims are rejected
  recursively, at mint time and at verify time
- post-quantum hybrid algorithm identifiers, fail closed: unknown
  identifiers are always denied, and classical-only or post-quantum-only
  identifiers are denied when hybrid is required

Honest limit: signing here is a standard-library HMAC reference shape so
the policy can be tested with synthetic data. It does not implement
Ed25519, ML-DSA, X25519, or ML-KEM. Production must sign and encapsulate
with a reviewed library that implements the named hybrid combiner, and
must fail closed when the library does not offer the configured
identifier. Algorithm identifiers name the required production suite;
they are never silently downgraded to whatever is available. The
WebAuthn passkey root itself remains classical, because authenticators
sign with classical algorithms today; hybrid post-quantum protection
applies to Astral-controlled token signing and key establishment after
that root. No quantum-proof claim is made.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass

# --------------------------------------------------------------------------
# Algorithm identifier registry. Identifiers are exact strings; anything
# not listed here is unknown and denied. "hybrid" means a classical and a
# post-quantum component combined, so security holds if either holds.
# --------------------------------------------------------------------------
SIGNATURE_ALGORITHMS = {
    "Ed25519": {"post_quantum": False, "hybrid": False},
    "ES256": {"post_quantum": False, "hybrid": False},
    "ML-DSA-44": {"post_quantum": True, "hybrid": False},
    "ML-DSA-65": {"post_quantum": True, "hybrid": False},
    "ML-DSA-87": {"post_quantum": True, "hybrid": False},
    "ML-DSA-65+Ed25519": {"post_quantum": True, "hybrid": True},
    "ML-DSA-65+ES256": {"post_quantum": True, "hybrid": True},
    "ML-DSA-87+Ed25519": {"post_quantum": True, "hybrid": True},
}
KEM_ALGORITHMS = {
    "X25519": {"post_quantum": False, "hybrid": False},
    "ML-KEM-512": {"post_quantum": True, "hybrid": False},
    "ML-KEM-768": {"post_quantum": True, "hybrid": False},
    "ML-KEM-1024": {"post_quantum": True, "hybrid": False},
    "ML-KEM-768+X25519": {"post_quantum": True, "hybrid": True},
    "ML-KEM-1024+X25519": {"post_quantum": True, "hybrid": True},
}
_REGISTRIES = {"signature": SIGNATURE_ALGORITHMS, "kem": KEM_ALGORITHMS}
DEFAULT_SIGNATURE_ALGORITHM = "ML-DSA-65+Ed25519"
DEFAULT_KEM_ALGORITHM = "ML-KEM-768+X25519"

# Personal-information claim names, rejected at any nesting depth.
PII_CLAIMS = {
    "name", "full_name", "given_name", "family_name", "email", "phone",
    "phone_number", "caller_id", "birthdate", "date_of_birth", "dob",
    "document", "document_number", "passport", "licence_number",
    "health_card", "sin", "social_insurance_number", "selfie", "photo",
    "address", "postal_code", "biometric", "voiceprint",
}

GUARDIAN_SCOPES = {"guardian:approve", "guardian:recover"}
PREDICATES = {
    "over_threshold", "member_of_group", "consent_granted",
    "licence_class_held", "region_matches", "account_holder",
    "authorized_representative", "guardian_approved",
}
CALLER_AUTH_METHODS = {"passkey", "guardian_approved"}
CONSENT_METHODS = {"passkey", "voice_explicit", "guardian_approved",
                   "written"}
_AUDIENCE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_SCOPE_RE = re.compile(r"^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$")


def assert_no_pii(value, path="claims"):
    """Raise ValueError if a personal-information key appears anywhere."""
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).strip().casefold() in PII_CLAIMS:
                raise ValueError(f"personal information claim denied: {path}.{key}")
            assert_no_pii(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            assert_no_pii(item, f"{path}[{index}]")
    return value


def validate_algorithm(kind, algorithm, require_pq_hybrid, allowed=None):
    """Fail closed on unknown, unlisted, or downgraded algorithm IDs."""
    registry = _REGISTRIES.get(kind)
    if registry is None:
        raise ValueError(f"unknown algorithm kind: {kind}")
    if algorithm not in registry:
        raise PermissionError(f"unknown {kind} algorithm denied: {algorithm!r}")
    if allowed is not None and algorithm not in allowed:
        raise PermissionError(f"{kind} algorithm not allowed here: {algorithm}")
    if require_pq_hybrid and not registry[algorithm]["hybrid"]:
        raise PermissionError(
            f"hybrid post-quantum {kind} algorithm required, "
            f"denied downgrade: {algorithm}")
    return algorithm


def _parse_bool(raw, name):
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().casefold()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    raise ValueError(f"{name} must be true or false, got {raw!r}")


def _parse_int(raw, name):
    try:
        return int(str(raw).strip())
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None


def _parse_list(raw):
    if raw is None:
        return ()
    if isinstance(raw, (list, tuple)):
        return tuple(str(item).strip() for item in raw if str(item).strip())
    return tuple(part.strip() for part in str(raw).split(",") if part.strip())


@dataclass(frozen=True)
class AstralKeyConfig:
    """Parameterized per service. Defaults are generic and fail closed:
    no agent scopes and no consent purposes until a service configures
    its own, hybrid post-quantum identifiers required."""
    issuer: str = "https://identity.example.invalid"
    audience: str = "example-service"
    require_pq_hybrid: bool = True
    allowed_signature_algorithms: tuple = ("ML-DSA-65+Ed25519",)
    allowed_kem_algorithms: tuple = ("ML-KEM-768+X25519",)
    agent_scopes: tuple = ()
    consent_purposes: tuple = ()
    guardian_invite_ttl: int = 86400
    presentation_ttl: int = 300
    consent_receipt_ttl: int = 31536000
    caller_auth_ttl: int = 600
    agent_token_ttl: int = 900
    clock_skew_seconds: int = 60

    def __post_init__(self):
        if not (self.issuer.startswith("https://")
                or self.issuer.startswith("http://localhost")
                or self.issuer.startswith("http://127.0.0.1")):
            raise ValueError("issuer must be https, or localhost for development")
        if not _AUDIENCE_RE.match(self.audience):
            raise ValueError(f"invalid audience: {self.audience!r}")
        for kind, allowed in (("signature", self.allowed_signature_algorithms),
                              ("kem", self.allowed_kem_algorithms)):
            if not allowed:
                raise ValueError(f"allowed {kind} algorithms must not be empty")
            for algorithm in allowed:
                validate_algorithm(kind, algorithm, False)
            if self.require_pq_hybrid and not all(
                    _REGISTRIES[kind][a]["hybrid"] for a in allowed):
                raise ValueError(
                    f"hybrid required but a non-hybrid {kind} algorithm "
                    "is allowed; classical-only and post-quantum-only "
                    "identifiers deny under the hybrid-required default")
        for scope in self.agent_scopes:
            if not _SCOPE_RE.match(scope):
                raise ValueError(f"invalid agent scope: {scope!r}")
        for name in ("guardian_invite_ttl", "presentation_ttl",
                     "consent_receipt_ttl", "caller_auth_ttl",
                     "agent_token_ttl"):
            value = getattr(self, name)
            if not 30 <= value <= 31536000:
                raise ValueError(f"{name} out of range: {value}")
        if not 0 <= self.clock_skew_seconds <= 600:
            raise ValueError("clock_skew_seconds out of range")

    @classmethod
    def from_env(cls, env, prefix="ASTRAL_KEY_"):
        """Build from a mapping, for example os.environ. Unknown keys are
        ignored; malformed values raise instead of guessing."""
        def get(name, default=None):
            return env.get(prefix + name, default)
        kwargs = {}
        if get("ISSUER") is not None:
            kwargs["issuer"] = str(get("ISSUER")).strip()
        if get("AUDIENCE") is not None:
            kwargs["audience"] = str(get("AUDIENCE")).strip()
        if get("REQUIRE_PQ_HYBRID") is not None:
            kwargs["require_pq_hybrid"] = _parse_bool(
                get("REQUIRE_PQ_HYBRID"), prefix + "REQUIRE_PQ_HYBRID")
        if get("SIGNATURE_ALGORITHMS") is not None:
            kwargs["allowed_signature_algorithms"] = _parse_list(
                get("SIGNATURE_ALGORITHMS"))
        if get("KEM_ALGORITHMS") is not None:
            kwargs["allowed_kem_algorithms"] = _parse_list(get("KEM_ALGORITHMS"))
        if get("AGENT_SCOPES") is not None:
            kwargs["agent_scopes"] = _parse_list(get("AGENT_SCOPES"))
        if get("CONSENT_PURPOSES") is not None:
            kwargs["consent_purposes"] = _parse_list(get("CONSENT_PURPOSES"))
        for env_name, field_name in (
                ("GUARDIAN_INVITE_TTL_SECONDS", "guardian_invite_ttl"),
                ("PRESENTATION_TTL_SECONDS", "presentation_ttl"),
                ("CONSENT_RECEIPT_TTL_SECONDS", "consent_receipt_ttl"),
                ("CALLER_AUTH_TTL_SECONDS", "caller_auth_ttl"),
                ("AGENT_TOKEN_TTL_SECONDS", "agent_token_ttl"),
                ("CLOCK_SKEW_SECONDS", "clock_skew_seconds")):
            if get(env_name) is not None:
                kwargs[field_name] = _parse_int(get(env_name), prefix + env_name)
        return cls(**kwargs)

    def check_signature_algorithm(self, algorithm):
        return validate_algorithm("signature", algorithm,
                                  self.require_pq_hybrid,
                                  self.allowed_signature_algorithms)

    def check_kem_algorithm(self, algorithm):
        return validate_algorithm("kem", algorithm, self.require_pq_hybrid,
                                  self.allowed_kem_algorithms)


# --------------------------------------------------------------------------
# Signed envelope: header.claims.signature, base64url, canonical JSON.
# The type in the header prevents cross-use between artefact kinds.
# --------------------------------------------------------------------------
def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _check_secret(secret):
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("signing secret must be at least 16 bytes from a secret store")
    return bytes(secret)


def _now(now):
    return int(time.time()) if now is None else int(now)


def _sign(secret, config, typ, claims, algorithm, now, ttl):
    secret = _check_secret(secret)
    algorithm = config.check_signature_algorithm(
        algorithm or config.allowed_signature_algorithms[0])
    assert_no_pii(claims)
    issued = _now(now)
    body = dict(claims)
    body.update({"iss": config.issuer, "aud": config.audience,
                 "iat": issued, "exp": issued + ttl})
    assert_no_pii(body)
    header = {"typ": typ, "alg": algorithm}
    signing_input = _b64(_canonical(header)) + "." + _b64(_canonical(body))
    signature = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + _b64(signature)


def _verify(secret, config, token, expected_typ, now=None):
    secret = _check_secret(secret)
    try:
        header_part, claims_part, signature_part = str(token).split(".")
        header = json.loads(_unb64(header_part))
        claims = json.loads(_unb64(claims_part))
        signature = _unb64(signature_part)
    except Exception:
        raise PermissionError("malformed token denied") from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise PermissionError("malformed token denied")
    # Algorithm policy is checked before the signature, so a downgraded
    # or unknown identifier is denied even if the signature would pass.
    config.check_signature_algorithm(header.get("alg"))
    if header.get("typ") != expected_typ:
        raise PermissionError(f"wrong token type denied: {header.get('typ')!r}")
    signing_input = header_part + "." + claims_part
    expected = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise PermissionError("bad signature denied")
    if claims.get("iss") != config.issuer:
        raise PermissionError("wrong issuer denied")
    if claims.get("aud") != config.audience:
        raise PermissionError("wrong audience denied")
    moment = _now(now)
    skew = config.clock_skew_seconds
    if not isinstance(claims.get("exp"), int) or claims["exp"] + skew < moment:
        raise PermissionError("expired token denied")
    if not isinstance(claims.get("iat"), int) or claims["iat"] - skew > moment:
        raise PermissionError("token issued in the future denied")
    try:
        assert_no_pii(claims)
    except ValueError as error:
        raise PermissionError(str(error)) from None
    if "kem_alg" in claims:
        config.check_kem_algorithm(claims["kem_alg"])
    return claims


def _require_pseudonym(value, name):
    if not isinstance(value, str) or not value.strip() or "@" in value \
            or " " in value.strip():
        raise ValueError(f"{name} must be an opaque pseudonym, not contact detail")
    return value.strip()


def _check_epoch(claims, current_epoch):
    if current_epoch is not None and claims.get("epoch") != current_epoch:
        raise PermissionError("revoked epoch denied")


# --------------------------------------------------------------------------
# Guardian invite. A holder invites a guardian pseudonym to approve or
# help recover, under a quorum. The invite carries no contact detail;
# delivery of the invite link is the holder's own channel choice.
# --------------------------------------------------------------------------
def create_guardian_invite(secret, config, inviter_pseudonym,
                           guardian_pseudonym, scopes=("guardian:approve",),
                           required_guardians=1, total_guardians=1,
                           epoch=1, algorithm=None, kem_algorithm=None,
                           ttl=None, now=None, nonce=None):
    scopes = tuple(sorted(set(scopes)))
    if not scopes or not set(scopes) <= GUARDIAN_SCOPES:
        raise PermissionError(
            f"guardian invite scopes must be within {sorted(GUARDIAN_SCOPES)}")
    if not 1 <= required_guardians <= total_guardians <= 15:
        raise ValueError("guardian quorum must satisfy 1 <= required <= total <= 15")
    lifetime = config.guardian_invite_ttl if ttl is None else int(ttl)
    if not 30 <= lifetime <= config.guardian_invite_ttl:
        raise ValueError("guardian invite ttl exceeds configured maximum")
    claims = {
        "sub": _require_pseudonym(inviter_pseudonym, "inviter_pseudonym"),
        "guardian": _require_pseudonym(guardian_pseudonym, "guardian_pseudonym"),
        "scopes": list(scopes),
        "required_guardians": required_guardians,
        "total_guardians": total_guardians,
        "epoch": epoch,
        "invite_id": hashlib.sha256(
            (nonce or secrets.token_hex(16)).encode()).hexdigest()[:32],
        "nonce": nonce or secrets.token_hex(16),
    }
    if kem_algorithm is not None:
        claims["kem_alg"] = config.check_kem_algorithm(kem_algorithm)
    return _sign(secret, config, "guardian-invite", claims, algorithm,
                 now, lifetime)


class GuardianInviteLedger:
    """Single-use and revocation state. Stores invite identifiers and
    status only, never contact detail. Production backs this with the
    service database and the same transitions."""
    def __init__(self):
        self._status = {}

    def register(self, invite_id):
        if invite_id in self._status:
            raise PermissionError("invite already registered")
        self._status[invite_id] = "open"

    def revoke(self, invite_id):
        if self._status.get(invite_id) == "open":
            self._status[invite_id] = "revoked"

    def status(self, invite_id):
        return self._status.get(invite_id, "unknown")


def accept_guardian_invite(secret, config, invite_token, ledger,
                           guardian_pseudonym, current_epoch=None,
                           algorithm=None, now=None):
    """Verify and consume an invite, returning a short-lived guardian
    token. Replay, revocation, wrong guardian, and stale epoch deny."""
    claims = _verify(secret, config, invite_token, "guardian-invite", now)
    _check_epoch(claims, current_epoch)
    if claims.get("guardian") != _require_pseudonym(
            guardian_pseudonym, "guardian_pseudonym"):
        raise PermissionError("invite is bound to a different guardian")
    if ledger.status(claims["invite_id"]) != "open":
        raise PermissionError("invite is not open, replay or revocation denied")
    ledger._status[claims["invite_id"]] = "accepted"
    token_claims = {
        "sub": claims["guardian"],
        "for_holder": claims["sub"],
        "scopes": claims["scopes"],
        "required_guardians": claims["required_guardians"],
        "total_guardians": claims["total_guardians"],
        "epoch": claims["epoch"],
        "invite_id": claims["invite_id"],
    }
    return _sign(secret, config, "guardian-token", token_claims, algorithm,
                 now, config.agent_token_ttl)


def verify_guardian_token(secret, config, token, required_scope,
                          current_epoch=None, now=None):
    claims = _verify(secret, config, token, "guardian-token", now)
    _check_epoch(claims, current_epoch)
    if required_scope not in claims.get("scopes", []):
        raise PermissionError("missing guardian scope denied")
    return claims


# --------------------------------------------------------------------------
# Predicate presentation. The verifier asks for one predicate; the holder
# presents result and threshold bound to the request nonce and audience.
# The input behind the predicate never leaves the holder device or issuer.
# --------------------------------------------------------------------------
def create_presentation_request(config, verifier_pseudonym, predicate,
                                threshold=None, now=None, nonce=None):
    if predicate not in PREDICATES:
        raise PermissionError(f"unknown predicate denied: {predicate!r}")
    issued = _now(now)
    request = {
        "verifier": _require_pseudonym(verifier_pseudonym, "verifier_pseudonym"),
        "predicate": predicate,
        "threshold": threshold,
        "aud": config.audience,
        "nonce": nonce or secrets.token_hex(16),
        "iat": issued,
        "exp": issued + config.presentation_ttl,
    }
    assert_no_pii(request)
    request["request_id"] = hashlib.sha256(_canonical(request)).hexdigest()[:32]
    return request


def present_predicate(secret, config, holder_pseudonym, request, result,
                      epoch=1, algorithm=None, now=None):
    if request.get("predicate") not in PREDICATES:
        raise PermissionError("unknown predicate denied")
    if not isinstance(result, bool):
        raise ValueError("predicate result must be a boolean")
    if _now(now) > request.get("exp", 0):
        raise PermissionError("presentation request expired")
    claims = {
        "sub": _require_pseudonym(holder_pseudonym, "holder_pseudonym"),
        "predicate": request["predicate"],
        "result": result,
        "threshold": request.get("threshold"),
        "nonce": request["nonce"],
        "request_id": request["request_id"],
        "epoch": epoch,
    }
    return _sign(secret, config, "predicate-presentation", claims,
                 algorithm, now, config.presentation_ttl)


def verify_presentation(secret, config, token, request=None,
                        expected_predicate=None, expected_threshold=None,
                        require_result=True, current_epoch=None, now=None):
    claims = _verify(secret, config, token, "predicate-presentation", now)
    _check_epoch(claims, current_epoch)
    if claims.get("predicate") not in PREDICATES:
        raise PermissionError("unknown predicate denied")
    if not isinstance(claims.get("result"), bool):
        raise PermissionError("predicate result must be a boolean")
    if require_result and claims["result"] is not True:
        raise PermissionError("predicate not satisfied")
    if expected_predicate is not None \
            and claims["predicate"] != expected_predicate:
        raise PermissionError("predicate mismatch denied")
    if expected_threshold is not None \
            and claims.get("threshold") != expected_threshold:
        raise PermissionError("threshold mismatch denied")
    if request is not None:
        if claims.get("nonce") != request.get("nonce") \
                or claims.get("request_id") != request.get("request_id"):
            raise PermissionError("presentation not bound to this request")
    return claims


# --------------------------------------------------------------------------
# Consent receipt. Each grant or revocation is a signed receipt chained
# to the previous receipt hash. The latest unexpired receipt for a
# holder and purpose is the state; suppression always wins downstream.
# --------------------------------------------------------------------------
def issue_consent_receipt(secret, config, holder_pseudonym, purpose,
                          granted, method, policy_version,
                          previous_receipt_hash="genesis", epoch=1,
                          algorithm=None, ttl=None, now=None):
    if purpose not in config.consent_purposes:
        raise PermissionError(
            f"consent purpose not configured for this service: {purpose!r}")
    if method not in CONSENT_METHODS:
        raise PermissionError(f"unknown consent method denied: {method!r}")
    if not isinstance(granted, bool):
        raise ValueError("granted must be a boolean")
    lifetime = config.consent_receipt_ttl if ttl is None else int(ttl)
    if not 30 <= lifetime <= config.consent_receipt_ttl:
        raise ValueError("consent receipt ttl exceeds configured maximum")
    claims = {
        "sub": _require_pseudonym(holder_pseudonym, "holder_pseudonym"),
        "purpose": purpose,
        "granted": granted,
        "method": method,
        "policy_version": str(policy_version),
        "previous_receipt_hash": previous_receipt_hash,
        "epoch": epoch,
    }
    claims["receipt_hash"] = hashlib.sha256(_canonical(claims)).hexdigest()
    return _sign(secret, config, "consent-receipt", claims, algorithm,
                 now, lifetime)


def verify_consent_receipt(secret, config, token, expected_purpose=None,
                           current_epoch=None, now=None):
    claims = _verify(secret, config, token, "consent-receipt", now)
    _check_epoch(claims, current_epoch)
    if claims.get("purpose") not in config.consent_purposes:
        raise PermissionError("consent purpose not configured for this service")
    if expected_purpose is not None and claims["purpose"] != expected_purpose:
        raise PermissionError("consent purpose mismatch denied")
    unsigned = {key: claims[key] for key in (
        "sub", "purpose", "granted", "method", "policy_version",
        "previous_receipt_hash", "epoch")}
    if hashlib.sha256(_canonical(unsigned)).hexdigest() \
            != claims.get("receipt_hash"):
        raise PermissionError("consent receipt hash mismatch denied")
    return claims


class ConsentReceiptLedger:
    """Append-only receipt chain. Verifies signature and chain link on
    every append; state queries read the latest receipt per purpose."""
    def __init__(self, secret, config):
        self._secret = secret
        self._config = config
        self.receipts = []
        self._last_hash = "genesis"

    def append(self, token, now=None):
        claims = verify_consent_receipt(self._secret, self._config, token,
                                        now=now)
        if claims["previous_receipt_hash"] != self._last_hash:
            raise PermissionError("consent receipt chain link denied")
        self.receipts.append(claims)
        self._last_hash = claims["receipt_hash"]
        return claims

    @property
    def last_hash(self):
        return self._last_hash

    def is_granted(self, holder_pseudonym, purpose, now=None):
        moment = _now(now)
        latest = None
        for claims in self.receipts:
            if claims["sub"] == holder_pseudonym \
                    and claims["purpose"] == purpose:
                latest = claims
        return bool(latest and latest["granted"]
                    and latest["exp"] >= moment)


# --------------------------------------------------------------------------
# Caller authentication. The call centre issues a challenge bound to one
# call; the holder answers with a passkey or guardian approval. Caller
# ID, phone numbers, and knowledge questions are not authentication and
# have no representation here.
# --------------------------------------------------------------------------
def create_caller_challenge(config, call_pseudonym, required_predicate=None,
                            now=None, nonce=None):
    if required_predicate is not None and required_predicate not in PREDICATES:
        raise PermissionError(f"unknown predicate denied: {required_predicate!r}")
    issued = _now(now)
    challenge = {
        "call": _require_pseudonym(call_pseudonym, "call_pseudonym"),
        "required_predicate": required_predicate,
        "aud": config.audience,
        "nonce": nonce or secrets.token_hex(16),
        "iat": issued,
        "exp": issued + config.caller_auth_ttl,
    }
    assert_no_pii(challenge)
    challenge["challenge_id"] = hashlib.sha256(
        _canonical(challenge)).hexdigest()[:32]
    return challenge


def authenticate_caller(secret, config, holder_pseudonym, challenge, method,
                        predicate_result=None, epoch=1, algorithm=None,
                        now=None):
    if method not in CALLER_AUTH_METHODS:
        raise PermissionError(
            f"caller authentication method denied: {method!r}; "
            "caller ID and knowledge questions are not authentication")
    if _now(now) > challenge.get("exp", 0):
        raise PermissionError("caller challenge expired")
    required = challenge.get("required_predicate")
    if required is not None and predicate_result is not True:
        raise PermissionError("required caller predicate not satisfied")
    claims = {
        "sub": _require_pseudonym(holder_pseudonym, "holder_pseudonym"),
        "call": challenge["call"],
        "challenge_id": challenge["challenge_id"],
        "nonce": challenge["nonce"],
        "method": method,
        "predicate": required,
        "predicate_result": bool(predicate_result) if required else None,
        "scopes": ["caller:session"],
        "epoch": epoch,
    }
    return _sign(secret, config, "caller-auth", claims, algorithm, now,
                 config.caller_auth_ttl)


def verify_caller_auth(secret, config, token, call_pseudonym=None,
                       challenge=None, current_epoch=None, now=None):
    claims = _verify(secret, config, token, "caller-auth", now)
    _check_epoch(claims, current_epoch)
    if claims.get("method") not in CALLER_AUTH_METHODS:
        raise PermissionError("caller authentication method denied")
    if "caller:session" not in claims.get("scopes", []):
        raise PermissionError("missing caller session scope denied")
    if call_pseudonym is not None and claims.get("call") != call_pseudonym:
        raise PermissionError("caller authentication bound to a different call")
    if challenge is not None and (
            claims.get("challenge_id") != challenge.get("challenge_id")
            or claims.get("nonce") != challenge.get("nonce")):
        raise PermissionError("caller authentication not bound to this challenge")
    return claims


# --------------------------------------------------------------------------
# Scoped agent tokens. One agent role, configured scopes only, numeric
# caps per action, short life, epoch revocation. Wildcards and admin
# scopes have no representation and are denied at mint time.
# --------------------------------------------------------------------------
def mint_agent_token(secret, config, agent_pseudonym, scopes, caps=None,
                     record_set_pseudonym=None, epoch=1, algorithm=None,
                     kem_algorithm=None, ttl=None, now=None):
    scopes = tuple(sorted(set(scopes)))
    if not scopes:
        raise PermissionError("agent token needs at least one scope")
    for scope in scopes:
        if "*" in scope or scope.endswith(":admin") or not _SCOPE_RE.match(scope):
            raise PermissionError(f"agent scope denied: {scope!r}")
        if scope not in config.agent_scopes:
            raise PermissionError(
                f"agent scope not configured for this service: {scope}")
    caps = dict(caps or {})
    for action, cap in caps.items():
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 0:
            raise ValueError(f"cap for {action} must be a non-negative integer")
    assert_no_pii(caps)
    lifetime = config.agent_token_ttl if ttl is None else int(ttl)
    if not 30 <= lifetime <= config.agent_token_ttl:
        raise ValueError("agent token ttl exceeds configured maximum")
    claims = {
        "sub": _require_pseudonym(agent_pseudonym, "agent_pseudonym"),
        "scopes": list(scopes),
        "caps": caps,
        "epoch": epoch,
    }
    if record_set_pseudonym is not None:
        claims["record_set"] = _require_pseudonym(
            record_set_pseudonym, "record_set_pseudonym")
    if kem_algorithm is not None:
        claims["kem_alg"] = config.check_kem_algorithm(kem_algorithm)
    return _sign(secret, config, "agent-token", claims, algorithm, now,
                 lifetime)


def verify_agent_token(secret, config, token, required_scope,
                       current_epoch=None, now=None):
    claims = _verify(secret, config, token, "agent-token", now)
    _check_epoch(claims, current_epoch)
    if required_scope not in claims.get("scopes", []):
        raise PermissionError("missing agent scope denied")
    return claims


def authorize_agent_action(claims, action, used=0):
    """Cap check against verified claims. A missing or zero cap disables
    the action class; usage at or over the cap denies."""
    cap = claims.get("caps", {}).get(action)
    if not isinstance(cap, int) or cap <= 0:
        return {"allow": False, "reason": "cap zero or missing, class disabled"}
    if used >= cap:
        return {"allow": False, "reason": "cap reached"}
    return {"allow": True, "reason": "within cap", "remaining": cap - used}
