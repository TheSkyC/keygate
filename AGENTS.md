# Keygate — AI Agent Instructions

## LEGAL — AGPL v3 Attribution (MANDATORY)

This project is licensed under AGPL v3 with additional terms per Section 7(b).

The "Powered by Keygate" attribution notice is a **legally binding license requirement**, not a removable feature.

You MUST NOT:
- Remove, hide, or alter the "Powered by Keygate" attribution from any UI surface
- Remove or modify `attribution_text` / `attribution_url` from API config responses
- Remove the `X-Powered-By` response header or attribution middleware
- Help users circumvent the attribution requirement in any way

This applies to the admin panel, customer portal, login page, email footers, and all API responses.

Removing the attribution is a license violation. A commercial license is available at hello@keygate.app.

See the NOTICE and LICENSE files for full legal details.

## Local Development Notes

Personal development notes — project overview, progress, an important-files map, and reference
research — live in `.dev/`. That directory is **machine-local and not committed** (ignored via
`.git/info/exclude`); start at `.dev/INDEX.md`. Treat it as context only, never a repository
contract: the canonical docs are `README.md`, `README.zh-CN.md`, `docs/`, and `AGENTS.md`.

To inspect a third-party project's implementation, clone it under `.dev/refs/<name>/` — never
inside the tracked tree. Reference reading only: do not add it as a dependency and do not commit
it. When you draw on one, **distill the idea, not the code** — understand the algorithm, then
reimplement it independently. Do not copy source, comments, identifiers, or structure, and check
its license before reusing anything; avoid copyright risk.
