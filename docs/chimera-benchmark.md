# Chimera held-out calibration benchmark

`src/strata/benchmark.py`, CLI:
`strata chimera --benchmark [--snapshot public-snapshot.json]`

## Design
- Splits: synthetic cores and templates are manually assigned disjoint
  per split; snapshot rows split by `sha256(repo)` 50/20/30
  train/dev/held-out with every variant and metadata task of a repo in
  one split. Train is reserved, not used for fitting or selection. Personality/parameter variants are selected on **dev only**
  (accuracy, then Brier, then self-flag error capture; never confidence).
  Held-out rows are scored once, for the selected variant only.
- Metrics: accuracy, balanced accuracy, majority baseline, Brier vs
  base-rate Brier, 5-bin ECE, log loss, confusion counts, and self-flag
  (own probability within 0.2 of 0.5): flag rate, accuracy flagged vs
  unflagged, error-capture rate.
- Domains, never conflated:
  1. **Synthetic** defect/harmless cases, labels by construction, cores and surface
     templates disjoint across splits. The defect lexicon Chimera keys on
     is shared across splits — this measures template generalization, not
     vocabulary generalization. Hard cases included (quoted "error
     handling" harmless; lexicon-free defect).
  2. **Public-snapshot injected**: real public-repo name+description text
     with a known injected defect signal (strong/weak), harmless injection,
     quoted-error text, or no injection. Split by repo — every variant of
     a repo lands in one split. An injected label is **not** a claim the
     repo has a defect.
  3. **Public-snapshot metadata negative control**: observable metadata
     labels (`has_tests`/`has_ci`/`has_readme`, label fields withheld and
     label words scrubbed from evidence). Defect probability repurposed as
     metadata probability is expected to miscalibrate; it is reported, not
     hidden.
- Guardrails: aggregate output only, no per-repo verdict or repo names,
  private repos excluded by the snapshot loader, unknown (non-bool) labels
  excluded and counted never guessed, snapshot SHA-256 recorded,
  `verdict: null`, writes denied, no authorship/intent claim.

## Measured run (2026-12-12, caller-supplied public snapshot)
Snapshot SHA-256 `17c4b7124b554564d8ed0877a663a1fa416b29c68dbf9c5ada5cab253fb63298`: 42 public repos, 7 private excluded. Selected on dev:
`C-pattern` (Synthesizer, pattern 1.2).

| Held-out domain | n | Accuracy | Majority | Brier | Base-rate Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|
| Synthetic | 18 | 0.944 | 0.500 | 0.105 | 0.250 | 0.196 |
| Snapshot injected | 65 | 0.800 | 0.600 | 0.105 | 0.240 | 0.179 |
| Snapshot metadata (negative control) | 39 | 0.308 | 0.692 | 0.645 | 0.213 | 0.658 |

Honest readings:
- Synthetic/injected accuracy beats majority and Brier beats base-rate,
  but ECE ~0.18–0.20 means probabilities are **not well calibrated** in
  absolute terms; ranking is better than the numbers claim.
- Self-flag: synthetic flag rate 0.222 with error capture 0.0 (the one
  error was confident); snapshot domains flag rate 0.0 — probabilities
  saturate near 0/1 on repo text, so the uncertainty flag never fires
  there. Self-flagging as implemented does not catch its own errors on
  real text. That is a finding, not a pass.
- Negative control miscalibrates exactly as predicted (accuracy below
  majority, Brier far worse than base-rate): Chimera's probability is a
  defect-signal score, not a general repo-property probability.
- AUC is 1.0 synthetic/injected and 0.5 metadata: ranking is perfect
  where the score matches the task, chance where it does not, while ECE
  shows absolute probabilities still miscalibrated.
- Injected templates are shared across dev/held-out and errors are
  template-correlated (weak template missed systematically); effective
  n is closer to templates x repos than 65 independent trials. Metadata
  pooled accuracy is a prevalence artifact (balanced accuracy 0.5).
- Selected variant transform is benchmark-only; `investigate()` takes no
  params, so this is not a deployable configuration. Dev selection pools
  synthetic + injected dev rows, row-weighted.
- Small n throughout; intervals would be wide. Smoke calibration, not
  validation. No promotion of parameters is made from this run.
- CLI output shape changed: `--benchmark` now returns the calibration
  report only (legacy `benchmark_all()` mutations, which select on their
  own held-out set, are no longer bundled).
