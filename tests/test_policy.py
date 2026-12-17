import sys, pathlib, hmac, hashlib, time
sys.path.insert(0, str(pathlib.Path(__file__).parents[1]/"services/policy"))
from policy import decide, consent_gate
def test_read_open(): assert decide("balance", {})["allow"]
def test_gated_zero_cap(): assert not decide("outbound_call", {"outbound_call":0})["allow"]
def test_unknown_denied(): assert not decide("launch_missiles", {"x":1})["allow"]
def test_approval_binding():
    secret=b"s"; params=b"did=example"
    sig=hmac.new(secret,b"sms_send:"+params,hashlib.sha256).hexdigest()
    ok=decide("sms_send",{"sms_send":5},{"expires":int(time.time())+60,"signature":sig},secret,params)
    assert ok["allow"]
    bad=decide("sms_send",{"sms_send":5},{"expires":int(time.time())+60,"signature":sig},secret,b"other")
    assert not bad["allow"]
def test_consent(): assert consent_gate(True,True) and not consent_gate(True,False)
