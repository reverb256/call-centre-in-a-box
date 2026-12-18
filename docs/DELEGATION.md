# Variable Delegation: Employees Hand Off as Much as They Want

Date: 2026-12-17. Canadian spelling. No em dashes. Status: design, synthetic examples only, nothing live.

## Core rule

AI augments and empowers employees, giving them extra hands, never replacing them. Delegation is variable by design: each employee chooses, per task, how much to hand off to the AI, from nothing to nearly everything routine, and can turn the dial back at any time without penalty, explanation, or manager approval to reduce it.

Short line: **You set the dial. The machine carries what you hand it. You stay in charge.**

## The delegation dial

Five levels, named in plain words, same everywhere: Astral Desk, call centre, batch jobs, websites, private AI.

| Level | Name | What the AI does | What the employee does | Default for |
|---|---|---|---|---|
| 0 | Hands off | Nothing. Task stays fully human. | Everything. | Sensitive, new, or distrusted tasks |
| 1 | Prepare | Gathers, sorts, searches, summarizes. No draft sent anywhere. | Reads the brief, decides, writes. | First week, regulated content |
| 2 | Draft | Prepares a complete draft, record, or reply. | Reviews, edits, approves, sends. | Most customer-facing work |
| 3 | Act with approval | Prepares and stages the action, waits at the gate. | One tap approve, edit, or refuse. | Routine sends, bookings, follow-ups |
| 4 | Act within bounds | Acts inside written bounds, reports after. | Sets bounds, reviews the log, intervenes. | Low-risk, reversible, capped tasks only |

Level 4 is never available for: money movement, legal commitments, health information, first contact with a new person, irreversible deletes, or anything a regulator requires a named human to approve. Those cap at level 3 or lower, in code, not policy prose.

## Three dials, narrowest wins

1. **Person dial.** Each employee sets their own ceiling per task type. A veteran may run level 4 on intake sorting and level 1 on complaint replies. A new hire starts low and raises as trust builds.
2. **Team dial.** A team lead sets the team ceiling and the shared bounds: templates, tone, hours, caps. The team dial can lower the person dial, never raise it past what the person chose.
3. **Organization dial.** The owner sets hard limits: task classes that never exceed a level, spend caps, data classes, retention. This is the floor of safety, not a productivity lever.

Effective level for any action is the minimum of person, team, organization, and the task risk class. Reducing any dial takes effect immediately. Raising a dial requires the person whose work it is, plus team confirmation above level 3.

## Per task, not per person

Delegation attaches to task types, never to a worker score. Example matrix, one employee:

| Task | Dial | Bounds |
|---|---|---|
| Intake sorting | 4 | Known categories only, unknown goes to human queue |
| Appointment reminders | 3 | Approved template, business hours, cap 50 per day |
| Draft replies, routine | 2 | Employee edits and sends |
| Complaint replies | 1 | Summary and facts only, employee writes |
| Records and consent forms | 2 | Prepared record, employee verifies and signs off |
| Outbound calls | 0 | Human only, AI takes notes after |
| Batch document extraction | 3 | Human review sample, duplicate and faded pages flagged |

No individual surveillance metrics come out of this. Reporting is team level: hours returned, response time, error rate, backlog, staff satisfaction. A person running level 0 is a valid choice, not a performance flag.

## Astral Key enforcement

The dial is not a settings page promise. It is enforced by Astral Key scoped capability tokens:

- **Scopes name the level.** A token carries task scope plus delegation level, for example `intake:sort:level4`, `reply:draft:level2`, `reminder:send:level3`. No wildcards, no admin scope.
- **Caps ride in the token.** Numeric caps per action, per day, per dollar where relevant. Zero disables the class. Caps are checked server side on every call, atomically, so parallel agents cannot race past them.
- **Approval is signed and bound.** Level 3 actions wait for a signed approval bound to the exact parameters, expiring within one hour, single use. Edit the draft and the approval dies, a new one is required.
- **Epoch revocation is the off switch.** Turning a dial down, a team change, or an incident bumps the epoch and every outstanding token for that scope dies instantly. No waiting for expiry.
- **Zero knowledge holds.** Tokens carry pseudonym, scopes, level, caps, epoch, expiry, predicate results. No name, email, phone, or personal content in tokens, logs, or backups. The audit log records actor role, task, level, scope, record pseudonym, decision, and time, never content.
- **Post-quantum hybrid.** Token signing and key establishment use hybrid classical plus ML-DSA and ML-KEM where Astral controls the protocol, fail closed on downgrade. Passkey root limits stated honestly.

## Approval levels in the interface

The control pane shows, for every pending level 3 action: who is asking, what the AI prepared, what will happen if approved, what will not happen, scope, caps remaining, and expiry. Approve, edit, or refuse, each one tap, each recorded. Refusals are data for tuning bounds, never a mark against the employee.

Dial changes are visible to the person first. A manager can propose raising a team ceiling, the employee accepts or declines in their own pane. Declining is final for that proposal, no nagging loop.

## Astral Desk

- Records, consent, and approvals prepared at the employee dial level. Level 2 is the default for anything customer-facing.
- Record access by data class: public, workflow, personal, regulated. Higher class, lower maximum dial, enforced by token scope.
- Consent state and suppression checked before every send, regardless of level. Level 4 never overrides consent.
- Twenty holds workflow only, pseudonyms and dates. Personal fields unlock only when scope and dial both allow.

## Call centre

- AI intake, transcription, summaries, routing suggestions, and after-call records at the agent dial level.
- Human agents take conversations by default. AI voice handles only bounded classes the team chose, with synthetic voice disclosure, recording consent announced, decline continues unrecorded.
- Outbound calls and SMS denied by default, level 3 maximum, signed approval per campaign and per call class, caps enforced, CASL ledger and suppression first.
- Caller authentication by Astral Key challenge bound to one call pseudonym. Caller ID and knowledge questions are never authentication.

## Offer copy

Headline: Extra hands, your dial.

Body: We build private AI around the people you already employ, and each person chooses how much to hand off, task by task. One employee may let it sort intake and draft replies. Another may want summaries only. Both are right. The system prepares, your staff decide, and nothing customer-facing leaves without the approval level you set. Turn any dial down at any time and it stops, instantly, by design.

Bullets:
- Per person, per task delegation dial, five plain levels from hands off to act within bounds.
- Hard caps and signed approvals enforced by Astral Key, not by policy documents.
- Instant off switch by epoch revocation, per person, team, or whole organization.
- Success measured in hours returned, response time, and error rate, never headcount, never individual surveillance.
- Training included, in plain language, for the team who will actually use it.

Prices: private AI assessment $750, advice and fit only, no pilot or support plan offered until a built version is tested and Jeremy approves selling it. Canonical card in CAD: websites $1,500 / $2,500 / $3,500, care $75/month, Front Door Rescue $595, Inbox and Approval Sprint $495, Qwen4 batch $95 / $299 / $599, rescue $95/hour remote or residential and $125/hour business on-site. Tax stated in the fixed quote, 50/50, free 20-minute discovery call, hey@reverb256.ca, Winnipeg, Manitoba.

## Implementation sequence

1. Dial model and policy code in Astral Desk and call centre scaffolds: level resolution narrowest wins, task risk ceilings, cap checks, tests.
2. Token scope grammar with level suffix, approval binding, epoch revocation tests.
3. Control pane dial screens: person matrix, team ceiling, pending approvals, audit view, bilingual EN-CA and FR-CA.
4. Pilot with one team, synthetic then live bounded tasks, measure hours returned and staff satisfaction before widening.
5. Enterprise tier: tenant dials, cell caps, SIEM export, SCIM deprovision under five minutes, same trust model.

## Honest limits

- Metadata exists: task, level, timing, and volume are visible to operators. Content is not, by design.
- A compromised employee device defeats client-side protections. Device hygiene is part of onboarding.
- Level 4 inside bounds still makes mistakes inside those bounds. Bounds must be narrow, reversible, and reviewed from the log.
- Regulated predicates and health content stay gated after hardening and legal review.
