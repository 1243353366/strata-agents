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
