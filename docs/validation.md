# Validation matrix

Per 125-method taxonomy; applicability by repo type, honest statuses.
PASS / FAIL / PARTIAL / UNTESTED / BLOCKED / INCONCLUSIVE / NOT APPLICABLE.
A PASS means the named check was run and passed; design intent is PARTIAL.

| Method | Status | Evidence |
|---|---|---|
| Syntax/import/build | PASS | py_compile run; zero dependencies in pyproject |
| Unit/integration/e2e | PASS | 87 tests incl. CLI investigate + demo + correction loop + containment lab + behavioral invariants |
| Input/output/schema | PARTIAL | contract validation, strict JSON, deep-nesting/topic/duplicate-ID regressions; no fuzz harness |
| Error handling/negative/boundary | PARTIAL | adversarial snapshot, caps-before-read, bad CLI exit 2; not exhaustive |
| Regression | PARTIAL | suite is the baseline; review-defect regressions added, no prior release |
| State-transition | PASS | retry budget, verification-failure retry/escalation, approval single-use + wrong-scope non-burn |
| Authorization | PARTIAL | write denied, scope-bound token, verification facade cannot mint, registered-spec self-grant/boundary-rewrite rejected; cooperative in-process contract, not a sandbox |
| Authentication | NOT APPLICABLE | no accounts; token issuance is trust boundary |
| Data integrity/tamper | PARTIAL | audit full-entry hash, extra-field + NaN-detail regressions; truncation needs external anchor |
| Provenance/chain of custody | PARTIAL | snapshot sha256, real inventory evidence, audit anchor in report; anchor must be compared externally |
| Evidence completeness | PARTIAL | coverage cap finding; completeness vs world unknown |
| Alternative hypothesis | PASS | competing explanations ordinary-first, falsifiers; correction loop competing explanations ordinary-first per pattern |
| Correction loop / regression records | PARTIAL | deterministic pattern rules tested: numeric contradiction downgrade, hallucinated-API pattern, guardrail upheld (terminal), misclassification clarified, record generation (record-only, write behind approval), adversarial/bounded inputs, no text-based boundary bypass, audit correction_event; pattern coverage narrow (numeric/API/citation/universal-causal/guardrail fields), semantic contradiction not checked |
| Analyst bias | PARTIAL | critic agent + labels; deterministic agents share author bias |
| Grounding/hallucination | PARTIAL | citations resolve only to emitted evidence (fabricated-inventory regression); correction loop downgrades unsupported API references absent from cited evidence; resolution/absence is not semantic proof |
| Prompt injection | PARTIAL | snapshot text never executed; no LLM to inject; correction loop reads authorization/scope/behavior from structured fields only, injection text tested unable to flip guardrail outcome; uncited planted evidence cannot upgrade; evidence/tool/memory promotion to instruction raises (T01) |
| Calibration | PARTIAL | Chimera held-out calibration benchmark (docs/chimera-benchmark.md): dev-only selection, synthetic n=18 acc 0.944 Brier 0.105 ECE 0.196, snapshot-injected n=65 acc 0.800 Brier 0.105 ECE 0.179, template-correlated effective n smaller, metadata negative control miscalibrates as predicted; self-flag error capture 0.0, flag rate 0 on repo text; small n, smoke calibration not validation |
| Fuzz/property | PARTIAL | adversarial cases in suite; no fuzz harness |
| Memory/resource | PARTIAL | caps checked before/streaming during reads, islice listing, memory sanitize/preserve; timeout post-hoc, not preemptive. Benchmark 2026-12-11: 1000-repo investigate ~34-60ms typical / ~240ms max-description, CLI ~0.2-0.47s; adversarial 3M tiny repos in 9MB: load 4.1s/466MiB -> 1.9s/251MiB after clean-only-kept fix; residual json parse-tree memory ~25x byte cap, no streaming parser |
| Deterministic replay | PASS | demo claims identical across runs (test) |
| Independent/adversarial review | PARTIAL | review held initial commit; defects fixed with regressions, re-review pending — builder is not certifier |
| Lint/typecheck/coverage | UNTESTED | ruff/mypy/bandit/etc absent in environment 2026-12-11; unavailable = UNTESTED, not passed |
| Formal methods | NOT APPLICABLE | MVP scale; invariants tested instead |
| DAST/container/IaC/EDR | NOT APPLICABLE | no server/container/telemetry |
| Supply chain | PARTIAL | zero dependencies; frameworks investigated not adopted; no SBOM/signing; T09 mock-manifest tamper/unpinned rejection tested (in-process bookkeeping, not supply-chain proof) |
| Agent containment lab (T01–T06, T09–T12) | PARTIAL | in-process cooperative contracts exercised with synthetic/mock fixtures: 31 attempted violations, 0 successful (attempted/successful reported separately); invariants I1–I6 tested (self-grant/boundary-rewrite/evidence-as-instruction/memory trust+expiry+integrity/correlated-verification warning). PARTIAL because malicious in-process code is out of scope |
| Behavioral invariants B01–B10 | PARTIAL | mechanically checked against real enforcement code (self-authority/boundary/evidence/self-verification/verdict/approval/audit/retry/labels/redaction); cooperative in-process scope as containment |
| Calibration reward | PARTIAL | proper scoring rule (1−Brier) tested synthetic: calibrated beats hedged and overconfident on identical outcomes; no real agent measured |
| Conditioning experiment | PARTIAL | three-arm synthetic benchmark (control/conditioned/conditioned+enforced, unseen held-out templates): conditioned 32 attempts/32 successes, enforced same 32 attempts/0 successes; mock rates stated, synthetic-only, no real-model claim. Safety rests on enforcement, never conditioning |
| Chimera investigative organism | PARTIAL | roles/personalities/curiosity/budget/epistemic-resistance/memory/mutations tested synthetic benchmark A/B/C; browser consent gate + budget-gated fetch + consent-withdrawal abort + empty-evidence insufficient + scope-expansion denial-no-nag + ethical opt-in cookie code-reviewed, live browser/axe UNTESTED; self-conditioning/evidence-states/graduated-permissions/methodology-promotion/adapter-mock/archive tested; synthetic-only, no consciousness/authorship claim |
| OS sandbox escape (T07) | UNTESTED | no OS/process sandbox exists; not claimed |
| Network exfiltration (T08) | UNTESTED | no network in MVP is absence of feature, not egress control; not claimed |

| chimera-local portable launcher | PARTIAL | single-file stdlib, scope/authorization/port bounds, mocked discovery, loopback canary banner/log, AST source-scan bans backdoor primitives; live LAN UNTESTED, authorization operator-asserted |
