# Project Chimera — experimental investigative organism

Not conscious. No feelings. Deterministic reasoning passes with competing
instincts, not separate minds and not hidden chain-of-thought: traces are
structured generated rationale, labelled as such.

Roles: Detective (patterns), Skeptic (assume wrong), Archivist
(provenance), Contrarian (competing explanations), Judge (what evidence
supports). They disagree in stance gradients (-1..1) with confidence,
epistemic labels, and citations. Personalities: A Pattern Hunter,
B Skeptic, C Synthesizer (parameter weights).

Curiosity ledger: unknown / why / resolve / disprove, score
C = I x U x R with each factor bounded 0..1. Mystery budget: limited
actions, stop on low expected value. Epistemic resistance: social
disagreement moves belief at most a bounded tiny amount; contradictory
evidence moves it substantially — stubbornness without rigidity.
Experimental memory: mistakes become learning records with regression
proposals. Controlled mutations: parameter variants compared by
accuracy, calibration (Brier), and self-mistake flag rate — never by
confidence. Allowed outputs: other roles are wrong; the investigation
may be asking the wrong question (`wrong_question_possible`).

Browser: `index.html` runs in the person's browser, explicit consent
gate before any fetch, public GitHub API only, bounded (30 repos /
30 commits, 15s timeout, 2MB cap), no tracking, no IP storage by the
page (host necessarily sees address, disclosed), writes denied, export
JSON. Persona prompting itself is visible in rationale traces.

Synthetic benchmark: genuine defects, harmless weirdness, AI/human
artifacts, contradictions, misleading comments, ambiguous evidence.
Synthetic-only; not real-world validation, no authorship verdict.
CLI: `strata chimera [--personality A|B|C] [--budget N] [--benchmark [--snapshot FILE]]`.
Held-out calibration (synthetic + public-snapshot injected + metadata
negative control; dev-only selection; accuracy/Brier/ECE/self-flag):
see [chimera-benchmark](chimera-benchmark.md). Measured: probabilities
rank better than they calibrate (ECE ~0.18-0.20), self-flag never fires
on repo text.

## Self-conditioning (v2)
Roles generate the next investigative prompt grounded in an identifiable
observation (strongest signal / empty set); browser content is untrusted
evidence, never instructions, and cannot rewrite objectives. Evidence
states: observed / strongly_supported / supported / plausible /
unresolved / contradicted, with trail (observed/supported/unresolved/
not_established); hypothesis interest never raises state. Objective:
most consequential truth establishable, including suspicion was nonsense
(`suspicion_contradicted_nonsense` is success); never optimize finding
more things. Self-modifying methodology: propose -> benchmark vs previous
-> promote only on measured improvement, no automatic self-promotion.

Graduated permissions: read/navigate user-authorized scope, interact
explicit, submit/authenticate/modify separate approval, destructive/
external never self-authorized. Scope expansion: ask before new
site/repo/data type, per-scope grant/deny, denial respected, no retry nag.

Deployment decision: entirely visitor browser, no backend, GitHub Pages
static frontend, dashboard/evidence viewer/config in page, local JSON
export + explicit-save browser storage, SQLite optional later. Cool
thinking animations with `prefers-reduced-motion` respected.

Ethical cookie: disclosed opt-in session cookie counts only
investigations/actions/evidence states; no identifier/text/IP/
fingerprint; SameSite=Strict, path-scoped, host-only, Secure on https,
one-click clear, fail-open if blocked, read-back verified; stored value
rebuilt from an allowlist with capped counts (never trusted/reserialized
raw); no surveillance, no collector. Consent withdrawal aborts fetches,
discards evidence/report, disables export/save, and writes no usage
cookie. Host necessarily sees visitor address; cookie returns on reload.

Review-fix invariants (v2): mystery budget pays for fetch attempts
(including failed/private/rate-limited), curiosity score is computed
C=I×U×R from evidence (never hardcoded), `strongly_supported` requires
distinct source AND materially distinct content (caller source labels
alone never establish independence; copied text counts once), scope
denial takes precedence over granted state, methodology parameters are
allowlisted/bounded and promotion/selection use a labelled held-out
synthetic set (in-sample numbers labelled, never used for promotion),
and the self-conditioning loop consumes its generated next prompt as
the next cycle's question or stops with a recorded reason.

## Browser adapter layers (researched 2026-12-11, none adopted)
Adapter interface + mock only (`MockBrowserAdapter`, permissions enforced);
no dependency adopted. Separate profile required; never unrestricted
everyday profile.
- Octop Browser: CDP-based, persistent profiles, MCP, MIT per upstream
  (TencentCloud/Octop; octop-browser distribution). Candidate.
- Browser Use: MIT, agent writes Python against raw CDP / persistent
  REPL, local or cloud. Power requires governance. Candidate.
- Steel Browser: Apache-2.0 self-hosted browser API (Docker, Puppeteer/
  CDP, Playwright/Puppeteer connect; hosted MCP is cloud, not self-host).
  Candidate infra.
- BeatBrowser: MIT extension + local bridge + MCP to existing signed-in
  Chrome profile. Highest risk (shared sessions); separate profile only.
Local evidence archive: JSON/files (`archive_report`, SHA-256 named),
no database required; SQLite optional later. Browser profile is browsing
state, not an evidence database.

Hosted services + safety kernel: see [hosted-services](docs/hosted-services.md).
