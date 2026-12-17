import hashlib, hmac, time
READ={"balance","cdr_list","did_list","queue_status"}
GATED={"outbound_call","sms_send","did_purchase","recording_delete"}

# Post-quantum hybrid defaults where Astral controls the protocol:
# approvals sign as ML-DSA-65+Ed25519 and key establishment runs
# ML-KEM-768+X25519 by default. Hybrid means both components, so
# security holds if either holds. Classical-only, post-quantum-only,
# unknown, or missing identifiers deny under the hybrid-required
# default. The WebAuthn passkey root itself remains classical; no
# quantum-proof claim. Reference HMAC shape only: production uses a
# reviewed hybrid combiner and fails closed when it is unavailable.
SIGNATURE_ALGORITHMS = {"Ed25519": False, "ES256": False,
    "ML-DSA-65": False, "ML-DSA-87": False,
    "ML-DSA-65+Ed25519": True, "ML-DSA-65+ES256": True,
    "ML-DSA-87+Ed25519": True}
KEM_ALGORITHMS = {"X25519": False, "ML-KEM-768": False,
    "ML-KEM-1024": False, "ML-KEM-768+X25519": True,
    "ML-KEM-1024+X25519": True}
DEFAULT_SIGNATURE_ALGORITHM = "ML-DSA-65+Ed25519"
DEFAULT_KEM_ALGORITHM = "ML-KEM-768+X25519"
def validate_algorithm(kind, algorithm, require_pq_hybrid=True):
    registry = {"signature": SIGNATURE_ALGORITHMS,
                "kem": KEM_ALGORITHMS}.get(kind)
    if registry is None or algorithm not in registry:
        return False
    return bool(registry[algorithm]) or not require_pq_hybrid
def approval_signature(secret, action, params=b"",
                       algorithm=DEFAULT_SIGNATURE_ALGORITHM):
    return hmac.new(secret, action.encode() + b":" +
                    str(algorithm).encode() + b":" + params,
                    hashlib.sha256).hexdigest()
def decide(action, caps, approval=None, secret=b"", params=b"", now=None, require_pq_hybrid=True):
    now = now or int(time.time())
    if action in READ:
        return {"allow": True, "reason": "read"}
    if action not in GATED:
        return {"allow": False, "reason": "unknown action denied"}
    if caps.get(action, 0) <= 0:
        return {"allow": False, "reason": "cap zero, class disabled"}
    if not approval or approval.get("expires",0) < now:
        return {"allow": False, "reason": "approval missing or expired"}
    if not validate_algorithm("signature", approval.get("alg"),
                              require_pq_hybrid):
        return {"allow": False, "reason": "approval algorithm denied: hybrid post-quantum required"}
    expect = approval_signature(secret, action, params, approval.get("alg"))
    if not hmac.compare_digest(expect, approval.get("signature","")):
        return {"allow": False, "reason": "approval not bound to exact params"}
    return {"allow": True, "reason": "approved within cap"}
def consent_gate(announced, explicit_yes):
    return bool(announced and explicit_yes)
