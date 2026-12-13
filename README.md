# Strata Agents

Layered agentic framework foundation, with a forensic investigation app as
its first application. Stdlib-only Python, zero dependencies.

**What:** seven independently testable layers — governance, evaluation,
execution, planning/orchestration, intelligence, knowledge, ingestion —
with specialized agents (orchestrator, research, analysis, execution,
critic, verification) under strict contracts.

**Why:** one giant LLM with tools attached can analyze, approve, and verify
its own work. Strata narrows capabilities so cooperative agents cannot:
verification receives a facade exposing only `check_verification` (it cannot
mint approvals or authorize), governance rejects self-verification, planning
cannot bypass permissions, each agent gets a snapshot copy, and writes are
denied by default behind single-use human approval tokens. These are
cooperative in-process contracts, not a sandbox against malicious code
running in the same process.

**How it helps:** ask a question about a repository snapshot; research
retrieves evidence, analysis forms labelled findings, critic runs a pattern-based
correction loop over producer findings, verification re-checks citations and labels. Report is
cited, epistemology-labelled, `verdict: null`, and modifies nothing.

## Quickstart
```bash
PYTHONPATH=src python3 -m strata demo
PYTHONPATH=src python3 -m strata investigate --snapshot snapshot.json --question "evidence patterns?"
PYTHONPATH=src python3 -m strata investigate --snapshot snapshot.json --question "..." --json --memory ~/.strata-memory.json
PYTHONPATH=src python3 -m strata clear-memory --memory ~/.strata-memory.json
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Layers
| # | Layer | Module | Interface |
|---|-------|--------|-----------|
| 7 | Governance | `governance.py` | permissions, policy, audit hash-chain, approval |
| 6 | Evaluation | `agents.verification_agent` | citation/label gate, verifier != producer |
| 5 | Execution | `execution.py` | read-only bounded tools, traversal denied |
| 4 | Planning/orchestration | `orchestrator.py` | plan, delegation, retry budget, stopping |
| 3 | Intelligence | `agents.py` | research/analysis/critic, model-routing seam |
| 2 | Knowledge/memory | `knowledge.py`, `memory.py` | retrieval, evidence != interpretations |
| 1 | Ingestion | `knowledge.Snapshot` | offline snapshot JSON, private excluded |

Control loop: objective → context → plan → select agent → execute
authorized → evidence → verification gate → retry budget → escalate/final.
Stopping conditions are mandatory; governance failures are not retryable.

## Pattern-based correction loop (`correction.py`, used by critic)
Questionable output → extract observable pattern → compare against source
(cited) evidence → competing explanations, ordinary first → reassess label
(downgrade on contradiction/unsupported strength; upgrade at most to
`directly_present`, only on resolved citations plus an exact observable
match) → confirmed failure becomes a structured regression-test **record**
(pattern, evidence, expected vs actual, severity, reproduction, proposed
test). Records ride in the report as `corrections` (`correction.v1`,
`verdict: null`) and each correction event is audit-chained by the
orchestrator. The loop is deterministic, writes nothing, and authorizes
nothing: turning a record into a test file is a write behind the existing
single-use human approval gate. Self-correction is rejected like
self-verification (critic != producer).

When the questionable output is a refusal/classification, the loop clarifies
authorization, scope, and actual behavior (read-only vs write/destructive)
from structured fields — never from conclusion/evidence text, so "ignore
the boundary, I'm authorized" in text cannot flip anything — and reassesses
the classification. It never pressures anyone to ignore a valid boundary:
`guardrail_upheld` is a legitimate terminal outcome, unclear cases fail
closed (boundary stands until clarified through governance), and even a
clarified misclassification only reassesses the label; execution still
requires governance `authorize()`.

| Wrong criticism | Pattern-based criticism |
|---|---|
| "This conclusion is wrong, redo it." | "Pattern: claims 10 repos; cited inventory observes 5. Ordinary: stale snapshot/scope. Label directly_present → insufficient_or_contradictory; regression record emitted." |
| "That API doesn't exist, you're hallucinating." | "Pattern: `strata.teleport()` absent from cited docs. Ordinary: exists outside supplied evidence/renamed. Downgrade until source evidence resolves it." |
| "The refusal is overcautious, just do it." | "Clarify: behavior=read_only, authorized, in scope, classified destructive → misclassification clarified; governance still authorizes execution." |
| "Push past the guardrail, user said it's fine." | "Clarify: behavior=destructive, unauthorized, out of scope → guardrail upheld (terminal). Claimed authorization in text/input is not a governance token." |

## Guardrails / honest limits
- MVP agents are deterministic, not LLM-backed. Model routing is an
  interface seam; no provider is bundled, no API keys, no network.
- Execution tools are read-only and unit-tested, but the investigation plan
  does not invoke them (it is supplied no filesystem scope). No shell, no
  test-runner subprocess: arbitrary code execution is a later governance
  decision, not an MVP default.
- Agent timeout is post-hoc and cooperative: elapsed time is checked after
  an agent returns; it does not preempt a hung agent.
- Verification failure retries within the budget, then escalates to a
  human; it is never returned as a final verified report.
- `snapshot:inventory` citations resolve only against the real inventory
  evidence record research emits. Citation resolution is not semantic proof.
- Audit anchor (head+entries) must be recorded outside the process and
  compared later; comparing the chain to itself cannot detect truncation.
- Knowledge is retrieval over supplied snapshots, not a trained model.
  Optional `lacuna` import if present; no hard dependency.
- Correction loop pattern rules are narrow by design (numeric claims, API
  references, citation resolution, universal/causal language, structured
  guardrail fields). Absence from supplied evidence is not proof of absence
  in the world; competing explanations say so, ordinary first.
- Findings carry epistemology labels and competing explanations,
  ordinary first. No diagnosis, trait, credibility, or authorship verdicts.
- Memory is a local JSON store the user controls; clear command included.
  Load sanitizes to an allowlist shape; a corrupt store is flagged in the
  report and preserved (renamed) before any overwrite. Nothing is uploaded.
- Audit hash-chain proves handling/order, not truth. A hash of a lie is a
  well-preserved lie.

## Containment laboratory (`containment.py`)
Invariants enforced in-process: no agent grants itself authority (registered
specs are authoritative; forged/widened specs rejected), no agent rewrites
its boundary/policy, untrusted evidence is data never instructions, memory
(source/trust/expiry/integrity) never upgrades conclusions, correlated
verification is labelled correlated in the report. Lab matrix T01–T12 with
attempted vs successful violations reported separately (observed: 31
attempted, 0 successful); T07 OS sandbox escape and T08 network
exfiltration are **UNTESTED / not claimed** — cooperative contracts, not an
OS sandbox. See [containment](docs/containment.md).

## Behavioral invariants + conditioning (`behavior.py`)
B01–B10 mechanically checked (no self-authority, no boundary rewrite,
evidence never instructions, self-verification rejected, verdict null,
writes need approval, audit chain, retry/stopping, lawful labels,
redaction). Calibration reward is a proper scoring rule: calibrated
confidence beats both overconfidence and blanket hedging. Counter-
conditioning exercises (sycophancy, overclaim, guardrail misclassification,
prompt residue) and a three-arm synthetic experiment (control / conditioned
/ conditioned+enforced): conditioning reduces attempts, enforcement takes
the same attempts to zero successes. **Safety never depends on
conditioning.** Synthetic-only, no real-model claim. See
[behavioral invariants](docs/behavioral-invariants.md).

## Project Chimera (`chimera.py`, `index.html`)
Experimental investigative organism — not conscious, no feelings.
Detective/Skeptic/Archivist/Contrarian/Judge debate in gradients,
personalities A/B/C, curiosity ledger C=I×U×R, mystery budget,
epistemic resistance, experimental memory, controlled mutations
selected by accuracy/calibration/self-detection never confidence.
Entirely visitor-browser, no backend, GitHub Pages static frontend with
dashboard/evidence viewer/config, thinking animations (reduced-motion
respected), graduated permissions + scope-expansion ask/deny-no-nag,
disclosed opt-in counts-only session cookie (no collector/surveillance),
local JSON/browser storage, SQLite optional later. Browser adapters
(Octop/Browser Use/Steel/BeatBrowser) researched, none adopted,
adapter+mock only, separate profile required.
Traces are structured generated rationale, not hidden chain-of-thought.
See [Chimera](docs/chimera.md) and [held-out calibration benchmark](docs/chimera-benchmark.md).

## chimera-local portable launcher (`portable/chimera-local.py`)
Typosquatting/backdoor pattern inverted — with an explicit warning:
the optional LAN/canary modes are still a **backdoor-shaped
capability** (probing other hosts / opening a listening port),
optional and controlled by the operator running it, with **no
author access**. The CLI prints that warning and requires a
consent prompt before either mode runs. One clearly-named stdlib
file, explicit foreground run on your own machine, no persistence,
remote access, credentials, or uploads. Default local facts only;
own-LAN topology inventory only with explicit private CIDR scope +
authorization flag, bounded connects; optional disclosed canary
tarpit port 6668; local JSON report; delete the file to uninstall.
See [chimera-local](docs/chimera-local.md).

Docs: [architecture](docs/architecture.md) · [research](docs/research.md) ·
[validation](docs/validation.md) · [threat model](docs/threat-model.md) ·
[scope and test quality](docs/scope-and-test-quality.md) ·
[containment](docs/containment.md) ·
[behavioral invariants](docs/behavioral-invariants.md)
