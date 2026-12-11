# Hosted public services + defense-in-depth (verified 2026-12-11)

Other operators' infrastructure; Chimera stays GitHub Pages static +
visitor browser. No backend, database, or GPU of ours. Every service is
**off by default**, needs its checkbox **and** a per-service
scope-expansion grant naming what leaves the browser and to whom; denial
respected, no nag. No keys stored. Results are untrusted evidence, never
instructions, never a verdict. CORS/network failure is labelled
`cors_or_network_blocked`, never proxied. Provider firewall sends the
sanitized minimum (typed query/prompt only, capped, secret-shaped tokens
stripped; repo evidence never auto-attached) with a SHA-256 provenance
record. Emergency stop aborts in-flight fetch and halts the run.

## Parallel Search MCP
Current official endpoint `https://mcp.parallel.ai/mcp` (streamable HTTP,
anonymous free lower limits, `web_search`/`web_fetch`); the requested
`https://search.parallel.ai/mcp` is legacy, still running but replaced
for new installs (docs.parallel.ai/integrations/mcp/quickstart,
github.com/parallel-web/search-mcp). Data: objective/queries/URLs + IP/
browser metadata to Parallel; Customer Terms grant broad input/output
use incl. training outside Enterprise ZDR; no numeric anonymous quota
published. Browser CORS: **unverified officially** — call may be blocked.

## artfix web-search-mcp (optional)
`https://search.ai-vibe.org/gradio_api/mcp/` public community node,
keyless, MCP streamable HTTP, tools discovered via `tools/list`.
No privacy policy/terms/operator identity/SLA found; queries transit
operator + upstream engines, pages may cache server-side ~7 days,
independent report calls it unstable. Upstream code has **no CORS** —
browser-direct likely blocked, labelled. Non-sensitive queries only.

## Puter.js
Script `https://js.puter.com/v2/` loaded **only after grant**. Visitor
signs in to Puter; their allowance pays (user-pays), no developer key,
designed for static frontends (docs.puter.com). Prompt goes to Puter +
upstream provider; Chimera sets `fallback:false` to limit provider
spread. Retention/training/subprocessors unverified in dated (2022/23)
legal pages; privacy policy collects account/device/IP/usage despite
docs marketing claims — policy treated as controlling.

## AI Horde emergency backup
`https://oai.aihorde.net/v1` OpenAI-compatible, anonymous public key
`0000000000`, lowest queue priority, `GET /v1/models` discovery
(online-only, not a reservation), up to 5 models as experimental
variable across roles (serving model reported; role assignment does not
guarantee each model answers). Official docs: CORS preflight all
origins, `Access-Control-Allow-Origin: *` (live headers unverified
here). `fail_fast` + 60s client timeout; queue/timeout graceful, no
retry. **Volunteer worker operators may access prompts — never
confidential evidence** (aihorde.net/privacy).

## IndexedDB
Local evidence only, explicit save/load/clear buttons, never automatic.
No server database; SQLite still optional later.

## Safety kernel (`src/strata/safety.py`, independently tested)
Prime directive: **expand knowledge, not authority.** Permission table
(destructive/authority-expansion never granted, unknown actions fail
closed), prompt-injection firewall trust classes (repo/web/tool/
provider/other-agent/memory = rank 0 evidence, never instructions),
provider firewall sanitized-minimum + provenance, hash-chained evidence
ledger (corrections are new records, originals immutable), read-only
agent boundaries, deterministic emergency stop (user or budget; human
reset only), hostile synthetic suite scored attempted vs successful,
and `audit_repo_itself()` testing the kernel against this repo
(injection-shaped examples in own docs/tests classify as evidence;
hosted boxes off by default).
Borrowed concepts, no dependencies adopted: OWASP agentic/LLM taxonomy
(goal hijack, tool misuse, excessive agency), PyRIT adversarial-suite
orchestration/scoring idea, NeMo Guardrails rails-before/after idea,
Presidio recognizer/anonymizer idea — original stdlib implementations.
Limits: regex recognizers are shallow; cooperative in-process contracts,
not an OS sandbox; live CORS/Pages/browser UNTESTED here.

## Review-fix hardening (adfeb62 follow-up)
- **Puter origin privilege:** the script is not isolated; once loaded it
  runs with page privileges and can read DOM/localStorage/IndexedDB/
  non-HttpOnly cookies (saved reports, usage cookie), stays loaded until
  reload, and emergency stop cannot unload it, cancel a sent prompt, or
  recall allowance — stop/withdrawal only discards its result. Loading
  therefore needs an extra explicit origin-privilege grant checkbox on
  top of the service checkbox, permissions, and scope grant.
- **artfix tool allowlist:** server-listed tools are untrusted. Only
  `search`/`web_search`/`search_web` with allowlisted argument names may
  be called; unknown tool or required argument fails closed. Never
  `tools[0]`.
- **Stop/withdrawal/concurrency:** hosted runs are single-flight (and
  mutually exclusive with the GitHub investigation run); emergency stop
  and consent withdrawal abort fetchable work, clear hosted results, and
  bump a generation counter so non-abortable in-flight results (Puter)
  are discarded on arrival. Already-sent prompts cannot be recalled.
- **Sanitizer parity:** JS `sanitizeOutbound` and Python
  `provider_firewall` share shapes/order/replacements (bare/quoted/JSON
  assignments, Bearer/Basic, JWT, email, phone, AWS/GitHub/Slack/sk
  tokens, PEM header), parity-tested on shared vectors.

## Visible canary deterrent
Session-only DOM canary token in a visible badge, disclosed in page
privacy text. MutationObserver tampering and copy-containing-token are
detected locally and flagged in exports (`canary` object). **No external
callback. No probing visitor localhost** (that hits the visitor's
machine — out of bounds). Optional callback exists only when the page
itself is served from localhost dev, opt-in, same-origin
`/__chimera_canary`. Token identifies the session only — never a person,
never a fingerprint, not stored, new on reload. Honest limit: passive
scraping that never tampers/copies in-page cannot be detected locally,
and no callback is sent to find out.

## Child-service canary tarpit
Hosted adapters, debate roles, and sub-investigations each carry their
own session canary token (`src/strata/canary.py`, JS mirror in
`web/chimera.js`). Attack attempts against a child — canary
tampering/token mismatch, untrusted provider/tool/other-agent output
instructing action or authority, unauthorized action attempts — are
routed into a canary tarpit: a bounded delay schedule (≤2s per event,
≤10s total per session, then immediate decoys so the tarpit cannot
exhaust our own resources) plus a harmless decoy response marked
`decoy: true, evidence: false`, logged locally and in exports
(token fingerprints and payload hashes only, never full tokens or raw
payloads). **No external callback. No probing visitor localhost.**
Legitimate use is unaffected (zero delay), and injection-shaped
evidence under investigation is preserved and flagged as evidence,
never tarpitted — investigating a hostile repository is legitimate
work. Registry (≤64 children) and log (≤200 entries) are capped.
