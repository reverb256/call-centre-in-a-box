# Astral Key integration

Call Centre in a Box carries the shared Astral Key proliferation module
at `services/astral_key/astral_key.py`. The same file, unchanged, lives
in sibling services such as Astral Desk. Services differ only by
parameterized configuration, so a fix or a new shape propagates by
copying one file and its tests, not by re-deriving policy per service.

Status: design and scaffold, synthetic data only, no live calls.
Signing in the reference module is a standard-library HMAC shape for
policy testing. Production uses Astral Key keys with a reviewed JOSE
or COSE library and a reviewed hybrid combiner, and fails closed when
the library does not offer the configured algorithm identifier.

## Shapes

| Shape | Call centre use | Key rules |
|---|---|---|
| Caller authentication | Prove the caller holds the account before account detail is discussed | Challenge bound to one call pseudonym, passkey or guardian approval only, caller ID and knowledge questions are not authentication, optional predicate such as `account_holder` |
| Predicate presentation | Prove membership, region, licence class, or authorized representative status in the IVR or with an agent | Result and threshold only, bound to verifier nonce and audience, unknown predicates deny, the input never leaves the holder device or issuer |
| Consent receipt | Recording consent, outbound call consent, and SMS consent under CASL | Signed, hash-chained, latest unexpired receipt is the state, revocation is a later receipt, unconfigured purposes deny, suppression still wins |
| Guardian invite | An authorized representative or family guardian helps a holder recover or approve | Single use, expiring, scopes limited to `guardian:approve` and `guardian:recover`, pseudonyms only, replay and revocation deny |
| Scoped agent token | One Hermes agent role per queue or job | Configured scopes only, no wildcards, no admin scope, numeric caps per action such as outbound calls and SMS sends, short life, epoch revocation; the policy gate checks the token before its existing approval and cap rules |

## Zero knowledge, no personal information

Every artefact carries pseudonyms, scopes, predicates, consent state,
and hashes. Names, email addresses, phone numbers, caller ID values,
birthdates, document data, selfies, and addresses are rejected
recursively at mint time and at verify time, so a correctly signed
token that somehow carries personal information still denies. The call
record keeps a call pseudonym and consent state, not a phone number in
the token, the audit log, or the agent prompt. Metadata still exists:
timing, queue, and call duration. Public copy must say exactly that.

## Post-quantum hybrid algorithm identifiers

Signature identifiers: `ML-DSA-65+Ed25519` by default, with
`ML-DSA-65+ES256` and `ML-DSA-87+Ed25519` available. Key encapsulation
identifiers: `ML-KEM-768+X25519` by default, with `ML-KEM-1024+X25519`
available. Policy is fail closed:

1. An unknown identifier always denies, at mint time and verify time.
2. When `ASTRAL_KEY_REQUIRE_PQ_HYBRID=true` (the default), classical-only
   identifiers such as `Ed25519` or `X25519` deny, and
   post-quantum-only identifiers such as `ML-DSA-65` or `ML-KEM-768`
   deny. Hybrid means both components, so security holds if either holds.
3. Algorithm policy is checked before the signature, so a correctly
   signed downgrade token still denies.
4. Turning the hybrid requirement off is an explicit operator decision
   in configuration, never a silent fallback when a library is missing
   an algorithm. A missing algorithm is an outage, not a downgrade.
5. A missing, classical-only, post-quantum-only, or unknown identifier
   in a token header or key-wrapping record denies before any signature
   or unwrap is trusted.

Honest limit: the WebAuthn passkey root itself remains classical,
because authenticators sign with classical algorithms today. Hybrid
post-quantum protection applies where Astral controls the protocol:
token signing (`ML-DSA-65+Ed25519` by default) and key establishment
(`ML-KEM-768+X25519` by default) after that root. No quantum-proof
claim is made. Tokens, schema, logs, and backups carry no personal
information: pseudonym, scopes, epoch, expiry, and predicate results
only.

## Parameterized configuration

All values come from `config/local.env`, filled from a secret store.
See `config/example.env` for the full list: issuer, audience
(`call-centre`), hybrid requirement, allowed signature and key
encapsulation identifiers, agent scopes, consent purposes, and
lifetimes for invites, presentations, receipts, caller authentication,
and agent tokens. No agent scopes and no consent purposes are enabled
until the operator configures them. Malformed values raise instead of
guessing.

Example agent scopes for the call centre: `queue:read`,
`ticket:write`, `call:place`, `sms:send`, `consent:read`,
`audit:read`. Example consent purposes: `recording`,
`outbound_call`, `sms`. Outbound and SMS remain disabled by the
existing caps and approval gate; a token never widens them.

## Verification

`python3 -m pytest tests -q` runs the policy tests plus
`tests/test_astral_key.py`, which covers caller binding, predicate
binding, consent chain and revocation, the guardian invite lifecycle,
agent scopes and caps, personal-information rejection, and
post-quantum hybrid fail-closed behaviour including signed downgrades.
Canadian spelling throughout. No em dashes.
