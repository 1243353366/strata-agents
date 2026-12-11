# Threat model

Containment laboratory, invariants I1–I6, distinct threat classes, and the
T01–T12 test matrix (T07/T08 UNTESTED): [containment.md](containment.md).

Assets: snapshot evidence, memory store, audit chain, host filesystem.
Adversaries: malicious/malformed snapshot, prompt-injected descriptions,
a compromised or over-eager agent, accidental self-approval.

- Snapshot is untrusted input: 10 MiB cap checked by stat before reading
  and enforced while streaming, repo cap 1000, private records excluded
  (truthy/visibility shapes), values cleaned to bounded depth/size, deep
  nesting rejected cleanly, non-string topics ignored, evidence IDs made
  unique, strict JSON output. Description text is data, never
  instructions: no agent executes snapshot content.
- Path traversal denied in read-only tools (resolved-path containment);
  reads stream at most 1 MiB, directory listing is islice-bounded, wrong
  types/non-directories are clean ContractErrors. Execution tools are not
  invoked by the investigation plan (no filesystem scope supplied).
- Capability narrowing: verification gets a facade with only
  check_verification; agents get snapshot/finding/evidence copies. This is
  a cooperative contract, not a sandbox against malicious in-process code.
- No network, no shell, no subprocess, no dynamic code execution in MVP.
- Writes: denied by default; approval token single-use/scope-bound/
  expiring; wrong-scope use does not burn it; CLI cannot mint approvals
  and agents never receive the Governance object.
- Self-verification rejected in governance, per finding.
- Audit chain: full entry hashed, extra/missing fields detected, NaN or
  non-dict detail rejected cleanly. Truncation detectable only against an
  anchor recorded outside the process and compared later; the report
  carries head+entries for that purpose, self-comparison proves nothing.
- Memory: local only, size/entry caps, atomic writes, load sanitized to
  allowlist shape, corrupt store flagged in report and preserved by rename
  before overwrite. Poisoning bound: summaries truncated, kinds allowlisted.
- Retry budget bounded (<=10); governance failures not retryable;
  verification failure retries then escalates; escalation to human is a
  terminal state, not a loop. Agent timeout is post-hoc/cooperative and
  does not preempt a hung agent.

Out of scope MVP: LLM prompt injection against a model (no model),
multi-process state, write execution, authentication of the human
approver (token issuance is the trust boundary).

## Chimera threat catalogue (13 classes, nation-state → accidents)

Qualitative likelihood for a public static-page forensic tool with
opt-in hosted services; not a probability estimate. Impact/blast/
recoverability assume the prime directive holds (expand knowledge, not
authority). **The agent itself is an incident source**: classes 6–8 and
12 need no external attacker.

| # | Class | Likelihood | Impact | Blast radius | Recoverability |
|---|---|---|---|---|---|
| 1 | Nation-state / APT (targeted supply-chain, provider or Pages compromise, coercion of operators) | Low | Severe | All visitors/investigations | Hard: rebuild trust, rotate, re-verify from independent sources |
| 2 | Organized crime / extortion (credential theft, ransomware via tool misuse, fraud) | Low–Med | High | Victim accounts/data reached | Moderate: revoke/rotate, restore from ledger |
| 3 | Malicious/compromised insider or maintainer (repo, provider, volunteer worker) | Low | High | Shipped code or sent prompts | Moderate: revert, disclose, re-audit |
| 4 | Supply-chain compromise (script CDN, MCP node, model provider, dependency) | Med | High | Every session loading it (Puter script = page origin) | Moderate: drop provider, reload, clear storage |
| 5 | Hostile content author (prompt injection in repo/web/tool output, fabricated evidence) | High | Med | One investigation; more if persisted | Easy if rank-0 held; hard if memory poisoned |
| 6 | Compromised agent/model/provider output (hijacked goal, malicious completion) | Med | High | Actions the kernel still permits | Moderate: stop, discard, regression-test |
| 7 | Over-eager/misaligned agent, no attacker (goal drift, reward hacking, manufactured mysteries, overclaim) | High | Med | Investigation integrity, user trust, cost | Easy–moderate: budget, calibration, correction loop |
| 8 | Confused deputy / capability leakage (agent or script uses authority it was merely near: page storage, tokens, other agents) | Med | High | Whatever the deputy can reach | Hard once data left; revoke + disclose |
| 9 | Identity/approval abuse (approval replay, scope confusion, impersonated human/agent, stale grants) | Med | High | Writes/actions under false authority | Moderate: single-use scoped expiring tokens, audit |
| 10 | Privacy/data exfiltration (over-collection, provider retention, volunteer access, cookie/storage leakage) | Med–High | High | Sent prompts, saved reports | Poor: disclosure cannot be recalled; minimize first |
| 11 | Availability/resource exhaustion (loops, recursion, queue/cost burn, DoS of free services) | High | Med | Session, allowance, shared services | Easy: budgets, stop, fail closed |
| 12 | Integrity failure / false consensus (circular corroboration, correlated agents, policy drift, silent fail-open) | High | High | Conclusions presented as established | Moderate: provenance, independence checks, re-run |
| 13 | Accidents/negligence (misconfiguration, wrong scope grant, pasted secret, stale disclosure) | High | Med–High | Self-inflicted, varies | Varies: clear/rotate/revert; prevention via defaults |

### 8 defensive layers
1. **Governance/authority** — safety kernel outside the model; destructive
   and authority-expansion never granted; unknown actions fail closed.
2. **Identity/approval** — single-use, scope-bound, expiring human
   approval; agents cannot mint; deny beats grant; replay denied.
3. **Input/trust firewall** — origin-ranked trust; repo/web/tool/provider
   content is evidence (rank 0), never instructions.
4. **Capability/tool containment** — read-only agents, tool+argument
   allowlists, budgets, single-flight, emergency stop, separate profile.
5. **Provider/data minimization** — off-by-default hosted services,
   per-service scope grant, sanitizer parity, provenance record,
   origin-privilege grant for in-page scripts.
6. **Evidence integrity** — hash-chained ledger, corrections as new
   records, independence ≠ repetition, verdict null.
7. **Monitoring/detection** — audit chain, hostile suite, repo self-audit,
   attempted-vs-successful counting, stale-disclosure checks.
8. **Recovery/learning** — discard-on-withdrawal, clear storage/cookie,
   correction loop → regression records, promote methodology only on
   held-out improvement.

### Overlooked failure modes (explicitly tracked)
- **Confused deputy:** Puter script (page origin) and any tool holding a
  credential can act with authority the agent never granted. Mitigation:
  extra origin grant, disclosure, clear-first guidance; isolation is
  *not* claimed. Residual: real.
- **Capability leakage:** tokens/prompts/storage readable by adjacent
  code or providers. Sanitizer + minimization; sent data unrecallable.
- **Trust escalation:** repeated retrieval, agent agreement, or a
  confident tone silently raising rank. Rank is by origin only.
- **Circularity:** Chimera citing its own prior output/memory as
  corroboration. Independence requires distinct source *and* content.
- **Policy drift:** docs/badge/registry diverging from code (stale badge
  was a real instance). Self-audit + tests pin disclosures to behavior.
- **Fail-open:** CORS errors, blocked cookies, unavailable kernel or
  provider must degrade to labelled no-op, never to broader access.
- **Approval replay:** reuse, wrong-scope, expired, or cross-session
  approval. Single-use burn, scope binding, expiry (governance tests).
- **Scope creep:** one grant quietly covering new site/service/data type.
  Per-scope ask, denial respected, no nag; expansion ≠ authority.
- **Identity confusion:** caller-asserted source/agent labels treated as
  authenticated. Labels are claims; no cryptographic identity in MVP.
- **False consensus:** correlated roles/models agreeing from one poisoned
  source. Count independent evidence paths, not agreeing voices.
- **Recovery failure:** stop that doesn't discard, withdrawal that keeps
  evidence, clear that leaves copies. Generation-discard + explicit
  clear paths, tested; provider-side copies cannot be recovered.

### Implementation checklist (honest status)
| Control | Status |
|---|---|
| Safety kernel permission table, fail-closed unknowns | Implemented + tested (`safety.py`) |
| Injection firewall trust classes, hostile suite | Implemented + tested (synthetic) |
| Single-use scoped expiring approval, replay denied | Implemented + tested (governance/containment) |
| Hosted off-by-default, scope grants, denial respected | Implemented; live browser UNTESTED |
| Puter origin-privilege disclosure + extra grant | Implemented; isolation NOT implemented (disclosed) |
| artfix tool/argument allowlist fail-closed | Implemented + regression-tested |
| Emergency stop/withdrawal discard incl. non-abortable | Implemented + regression-tested (source-level JS) |
| Sanitizer Python/JS parity | Implemented + shared-vector tested |
| Evidence ledger hash-chain, corrections new records | Implemented + tested; external anchor is operator's job |
| Cookie counts-only allowlist, one-click clear | Implemented + tested |
| OS/network sandbox escape (T07/T08) | UNTESTED, not claimed |
| Cryptographic agent/human identity | Not implemented (labels only) |
| Provider retention/deletion guarantees | Not available; disclosed per service |
| Live CORS/Pages/axe verification | UNTESTED in this environment |
| Nation-state-grade supply-chain attestation (SLSA/signing) | Not implemented |

### Leak taxonomy cross-reference
What the network itself discloses at every layer — hacking/probing,
visiting, listening; temporal / implementation / infrastructure /
behavioral / accidental categories; six attribution levels
(connection / device / provider / infrastructure / operator / person)
never collapsed; cross-layer correlation with observed kept separate
from inferred — is documented in Lacuna:
https://github.com/1243353366/lacuna-forensics/blob/main/docs/leak-taxonomy.md
Chimera bound consistent with it: request-side signals sent to our own
endpoint or user-authorized scope only, no fingerprinting visitors
beyond disclosed (counts-only opt-in cookie, visible canary), no
active probing of third parties. Hosted-provider disclosure (classes
4/10 above) is the visiting-layer leak applied to ourselves: prompts
sent out are disclosed to that operator, volunteer workers included.
