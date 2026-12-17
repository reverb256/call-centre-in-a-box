# Runbook

1. Provision: dedicated unprivileged user, FreeSWITCH, Postgres,
   CRM, STT, TTS, LLM endpoint, Hermes profile, agent workspace.
2. Secrets: inject from secret store, chmod 600, rotate on staff exit.
3. Provider: enable API, whitelist egress IP, read-only balance check
   first. DID purchase is a spend action, human approval, caps.
4. Dry run: internal extensions only, consent script, queue overflow,
   human takeover, recording decline path, audit chain verify.
5. Go live: one queue, business hours, daily report review first week.
6. Operate: weekly transcript sampling with consent, monthly access
   review, retention job proof, backup restore test quarterly.
