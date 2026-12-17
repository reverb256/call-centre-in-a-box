# Call Centre in a Box

Open source, generalized, parameterized, free-tier or self-hosted only.
Canadian spelling. No em dashes.

A private-by-default inbound call centre stack: FreeSWITCH telephony,
VoIP.ms trunk and DID provider through a gated MCP, Hermes agent
orchestration in an isolated agent workspace, local speech to text,
local text to speech, local LLM inference (HyperQwen or any
OpenAI-compatible endpoint), CRM and queue, IVR, recording consent,
CASL and PHIA safeguards.

Status: design and scaffold. No live calls, no DID purchase, no spend
in this scaffold. Every outbound, spend, send, and delete action is
denied by default and needs signed human approval with caps.

## Quick start (dry run)
1. Copy config/example.env to config/local.env and fill placeholders
   from your secret store. Never commit local.env.
2. docker compose -f deploy/docker-compose.yml config
3. python3 -m pytest tests -q
4. Read docs/ARCHITECTURE.md, docs/COMPLIANCE.md, docs/OFFER.md,
   docs/ASTRAL-KEY-INTEGRATION.md.

Astral Key proliferation: `services/astral_key/` is the shared module,
copied unchanged into sibling services and differentiated only by
parameterized configuration. Caller authentication, predicate
presentations, consent receipts, guardian invites, and scoped agent
tokens, with no personal information in any artefact and post-quantum
hybrid algorithm identifiers that fail closed. See
docs/ASTRAL-KEY-INTEGRATION.md.

## Licence
MIT. See LICENSE. Contributions: CONTRIBUTING.md. Security: SECURITY.md.
