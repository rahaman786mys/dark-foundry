# DARK FOUNDRY

A four-seat software factory. This document is enough for another team to stand the
factory up.

## Seats

| Seat | Mandate | Harness | Model | Effort | Owns |
|---|---|---|---|---|---|
| Lead | `mandates/lead.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | requirements ledger, assignment, integration, final report |
| Implementer | `mandates/implementer.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | one scoped work item at a time |
| Reviewer | `mandates/reviewer.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | independent acceptance tests, rejection, baseline measurement |
| Verifier | `mandates/verifier.md` | Codex | deepseek/deepseek-v4.1-flash-1017-free | high | user-facing surface, clean-container walkthrough, packaging |

## Design choices and why

- **Four seats, one owner per work item.** The score reads distribution from the room
  log, so every seat has to produce an artefact that changes the work, not a comment.
- **The Lead and the Reviewer never implement.** Separation is what makes a rejection
  real rather than a rubber stamp.
- **The Reviewer re-reads the specification cold and writes its own tests before reading
  the implementation.** Review is decorrelated from authorship.
- **Handoffs carry the complete specification and the absolute repository path.** The
  room log is the evidence that the code came out of the band.
- **Each stage is copied forward and widened, never backported.** Requirement
  accumulation stays visible, and no folder is built around a later stage's spec.

## What it cost

- Wall-clock: (fill in from the room log)
- Model spend per model: (fill in from `usage.json`)
- Tokens: (fill in)

## How it catches bad work

- (A real rejection: the requirement ID, what failed, what changed.)
- (A regression the reviewer caught after a later stage.)

## What we tried that failed

- (Mandates, seat splits or models that did not work, and what replaced them.)
