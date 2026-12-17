import hashlib, hmac, time
READ={"balance","cdr_list","did_list","queue_status"}
GATED={"outbound_call","sms_send","did_purchase","recording_delete"}
def decide(action, caps, approval=None, secret=b"", params=b"", now=None):
    now = now or int(time.time())
    if action in READ:
        return {"allow": True, "reason": "read"}
    if action not in GATED:
        return {"allow": False, "reason": "unknown action denied"}
    if caps.get(action, 0) <= 0:
        return {"allow": False, "reason": "cap zero, class disabled"}
    if not approval or approval.get("expires",0) < now:
        return {"allow": False, "reason": "approval missing or expired"}
    expect = hmac.new(secret, action.encode()+b":"+params, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, approval.get("signature","")):
        return {"allow": False, "reason": "approval not bound to exact params"}
    return {"allow": True, "reason": "approved within cap"}
def consent_gate(announced, explicit_yes):
    return bool(announced and explicit_yes)
