# Security

Secrets only from secret store injection or chmod 600 files. Never in URLs, logs, recordings metadata, or CRM notes. Outbound calling, SMS, DID purchase, and deletion are gated: risk class enabled, caps set, HMAC-signed per-call approval bound to exact parameters, expiry under one hour. Report vulnerabilities privately to the maintainer listed in your deployment config.
