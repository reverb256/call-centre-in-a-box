# Architecture

## Flow
Caller -> VoIP.ms DID -> SIP trunk -> FreeSWITCH -> IVR and queue ->
Hermes agent (isolated workspace) -> local STT -> local LLM ->
policy gate -> CRM lookup or ticket -> local TTS -> caller.
Human agent can take over at any point. Every transfer, recording,
and outbound attempt writes a hash-chained redacted audit record.

## Components, all free or self-hosted
- FreeSWITCH: SIP, IVR, queues, recording, conferencing. Alternative
  Asterisk or Kamailio plus RTPEngine for larger scale.
- VoIP.ms MCP: 222 methods catalogued in the companion build, read
  open, write spend send delete gated. Trunk, DID, subaccounts,
  routing, IVR, ring groups, queues, voicemail, SMS, CDR.
- Hermes: orchestration, approval tiers, profile scoping. Runs in
  agent-workspace-linux isolated desktop when GUI or browser work is
  needed, allowlist always on, network off by default.
- Local STT: whisper.cpp or faster-whisper. Local TTS: Piper.
  Bilingual EN-CA and FR-CA voices, synthetic voice disclosure.
- Local LLM: HyperQwen on owned GPU, or any OpenAI-compatible local
  endpoint. Concurrency capped, private data never leaves the box.
- CRM: Twenty self-hosted, or Postgres plus a thin internal UI.
  Queue state, callbacks, consent ledger, suppression list.
- Storage: Postgres, local object storage, encrypted backups twice,
  retention job deletes recordings and transcripts on schedule.

## Parameterization
Organization name, timezone, locales, hours, queues, greetings,
prices, caps, retention, and provider credentials are config or
secret store values. No operator specifics in code or examples.

## Failure modes
LLM down: IVR falls back to human queue and voicemail. STT low
confidence: ask repeat once, then human. Trunk down: provider
failover routing to voicemail, alert operator. Recording consent
declined: continue unrecorded, flag the call record.
