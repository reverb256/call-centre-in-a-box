import sys, pathlib, hmac, hashlib, time
sys.path.insert(0, str(pathlib.Path(__file__).parents[1]/"services/policy"))
from policy import (DEFAULT_KEM_ALGORITHM, DEFAULT_SIGNATURE_ALGORITHM,
                    approval_signature, decide, consent_gate, validate_algorithm)
def test_read_open(): assert decide("balance", {})["allow"]
def test_gated_zero_cap(): assert not decide("outbound_call", {"outbound_call":0})["allow"]
def test_unknown_denied(): assert not decide("launch_missiles", {"x":1})["allow"]
def test_approval_binding():
    secret=b"s"; params=b"did=example"
    sig=approval_signature(secret,"sms_send",params)
    ok=decide("sms_send",{"sms_send":5},{"expires":int(time.time())+60,"alg":DEFAULT_SIGNATURE_ALGORITHM,"signature":sig},secret,params)
    assert ok["allow"]
    bad=decide("sms_send",{"sms_send":5},{"expires":int(time.time())+60,"alg":DEFAULT_SIGNATURE_ALGORITHM,"signature":sig},secret,b"other")
    assert not bad["allow"]
def test_consent(): assert consent_gate(True,True) and not consent_gate(True,False)

def test_pq_hybrid_defaults_fail_closed():
    assert DEFAULT_SIGNATURE_ALGORITHM=="ML-DSA-65+Ed25519"
    assert DEFAULT_KEM_ALGORITHM=="ML-KEM-768+X25519"
    secret,params=b"test-secret",b"to=internal"
    for alg in ("Ed25519","ML-DSA-65","made-up",None,""):
        sig=approval_signature(secret,"sms_send",params,alg)
        approval={"expires":int(time.time())+60,"signature":sig}
        if alg: approval["alg"]=alg
        assert not decide("sms_send",{"sms_send":5},approval,secret,params)["allow"], alg
    for alg in ("X25519","ML-KEM-768","made-up",None):
        assert not validate_algorithm("kem",alg,True), alg
    assert validate_algorithm("kem","ML-KEM-768+X25519",True)
