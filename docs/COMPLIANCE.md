# Compliance safeguards, not legal advice

## Recording consent
Canada is generally one-party consent federally, but this stack
defaults stricter: announce recording, require explicit keypress or
verbal yes, continue unrecorded on decline, log consent state,
timestamp, and script version. Synthetic voice disclosure at start
of every AI-handled call, in the caller's language.

## CASL
No commercial electronic messages without express or implied consent
recorded in the consent ledger: source, date, scope, expiry.
Sender identification, non-home mailing address, unsubscribe honoured
without delay and within 10 business days, suppression checked
before every send. Outbound calling and SMS denied by default,
human approval per campaign and per call class, caps enforced.

## PHIA and health information, Manitoba
Health information is out of scope by default. No PHIN collection.
Clinic deployments need a PHIA information-manager agreement first,
minimum necessary data, role-based access, audit review, breach
process, and staff training records. Until then, reception and
scheduling metadata only, no clinical content in recordings,
transcripts, CRM notes, or LLM context.

## Privacy by design
Local STT, TTS, and LLM keep voice and transcripts on owned
hardware. Redact secrets, payment data, and identifiers from logs.
Retention defaults 30 days recordings, configurable per client.
Export and deletion on request, documented in the runbook.

## Telephony duties
Emergency calling: VoIP e911 registration per DID and location,
tested, never assumed. Caller ID accuracy, no spoofing. Do-not-call
list scrubbing for any approved outbound. A2P and SMS verification
duties stay with the operator, never bypassed.
