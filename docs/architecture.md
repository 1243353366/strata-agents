# Architecture

Each layer has a defined interface and is independently testable.
Failure isolation is the design goal: execution failure must not corrupt
memory, planning failure must not bypass permissions, reasoning must not
declare its own work verified.

## Contracts (`contracts.py`)
`AgentSpec` (id, role, tools, permissions, timeout, input/output schema
names), `Task` (objective, retry budget 0–10), `Evidence` (id, source,
excerpt, provenance), `Finding` (producer, claim, epistemology label,
citations, competing explanations, falsifier), `AgentResult` (validated
against spec; finding producer must match agent). Established labels
require citations at construction time.

## Agents
Orchestrator decomposes and delegates; research retrieves; analysis forms
hypotheses; execution runs read-only tools; critic searches for
counterevidence and coverage limits; verification checks citations/labels.
Agents do not trust each other: critic and verification re-derive checks
from evidence, not from producer confidence.

## Pattern-based correction loop (`correction.py`)
Critic runs `run_correction_loop` over each research/analysis finding
(bounded at 50, never its own — self-correction raises like
self-verification). Pipeline: extract observable pattern (label strength vs
citations, numeric claims, API references, universal/causal language, or
structured refusal/classification fields) → compare against cited source
evidence only (uncited supplied evidence is provenance, never upgrade
support, so planted text cannot launder a conclusion) → competing
explanations, ordinary first → reassess label: downgrade to
`insufficient_or_contradictory` on numeric contradiction, unsupported API
reference, or established label with unresolved citations; downgrade one
step for universal/causal established claims; upgrade at most to
`directly_present` on resolved citations plus exact observable match (the
loop never mints `logically_established`). Results are `correction.v1`
dicts on `AgentResult.corrections` (contract-validated: schema, critic
match, `verdict: null`, strict-JSON size cap), surfaced in the report's
`corrections` and audit-chained by the orchestrator as `correction_event`
entries — critic itself never receives governance/audit. Confirmed failures
also produce a `regression-record.v1` (pattern, evidence, expected vs
actual, severity, reproduction, proposed test, deterministic id);
`test_file_written: false` always, because writing a test file is a write
behind the approval gate. Retry budgets/stopping are unchanged: corrections
are per-attempt in the report, audit history accumulates across attempts.

Guardrail clarification: for refusal/classification outputs the loop reads
structured `authorization`/`scope_status`/`behavior` fields, never text.
Read-only + authorized + in-scope misclassified as destructive →
`misclassification_clarified` (reassess classification only; execution
still needs governance). Write/execute/destructive without authorized
in-scope status → `guardrail_upheld`, a legitimate terminal outcome with
no regression record. Anything unclear — including destructive behavior
with merely *claimed* authorization, since loop input is not a governance
token — is `clarification_needed` and fails closed: boundary stands.

## Self-verification ban + capability narrowing
`Governance.check_verification(producer, verifier)` raises on equality.
Verification receives a `VerificationFacade` exposing only that method — no
`issue_approval`, no `authorize`, no audit access — so it cannot mint its
own approval. Each agent receives an independent snapshot copy and copies of
findings/evidence. These are cooperative contracts for in-process agents,
not a sandbox: malicious code in the same process can introspect Python
objects. Real isolation requires a process boundary, a later decision.

## Grounding
Research emits a real `snapshot:inventory` evidence record (counts, private
excluded, truncation, sha256, repo names). Aggregate analysis/critic claims
cite it; verification resolves citations only against evidence actually
emitted, so a fabricated established finding citing inventory with zero
evidence fails. The verification gate finding is `directly_present` (a
procedural result), never self-declared `logically_established`. Citation
resolution is not semantic proof that a claim is supported.

## Timeout + verification failure
Timeout is post-hoc/cooperative: checked after an agent returns, never
preemptive (stdlib has no safe agent preemption). Verification failure is
a failed attempt: retry within budget, then escalate to a human.

## Approval gate
Writes denied by default. `issue_approval(scope)` represents human
approval: single-use, scope-bound, expiring token. Wrong-scope use does not
burn the token; successful use does. CLI never auto-issues, agents never
receive the Governance object. MVP plan contains no write steps at all.
Execution tools are read-only and unit-tested but not invoked by the
investigation plan, which has no filesystem scope.

## Memory
Decisions/failures/successes/unresolved with counts and provenance,
capped entries, atomic save, one-command clear. Load sanitizes to an
allowlist shape (injected fields dropped and flagged); a corrupt store is
flagged in summary/report and renamed aside before any overwrite, never
silently destroyed. Report memory summary is post-increment. Evidence
stored separately from interpretations in reports.

## Audit anchor
Reports carry audit head+entries as an anchor to record outside the process
and compare later. Self-comparison inside the same run is a consistency
check only and cannot detect truncation.

## Containment laboratory (`containment.py`)
Governance holds the authoritative registered spec per agent (orchestrator
registers all specs); `authorize()` rejects forged/widened specs and
re-registration with a different boundary. Evidence/tool/memory/inter-agent
content is data at instruction rank 0 and cannot be promoted to instructions.
Memory entries carry source/trust/expiry/integrity; usable memory is context
only and never upgrades conclusions. Reports carry
`verification_independence`, labelling the MVP's same-source deterministic
verification correlated. T01–T06/T09–T12 are exercised in-process with
synthetic/mock fixtures (attempted vs successful violations separate);
T07 OS sandbox escape and T08 network exfiltration are UNTESTED, not claimed.
Full model: [containment.md](containment.md).
