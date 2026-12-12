"""Chimera held-out calibration benchmark.

Two labelled domains, never conflated:
- synthetic defect/harmless cases, labels known by construction;
- caller-supplied public-repo snapshot cases, labels are observable
  metadata fields (has_tests/has_ci/has_readme) withheld from evidence.

Selection (personality/params) uses the dev split only. Held-out rows are
scored once for the selected variant. Aggregate output only: no per-repo
verdict, no repo names, private repos excluded, verdict always None.
"""
from __future__ import annotations
import hashlib, math, re
from .chimera import EvidenceItem, PERSONALITIES, investigate, validate_methodology_params
from .knowledge import Snapshot

SPLIT_SEED = "chimera-calibration-v1"
TASKS = ("has_tests", "has_ci", "has_readme")
_LABEL_TERMS = {
    "has_tests": r"\b\w*(test|spec|coverage)\w*\b",
    "has_ci": r"\b(ci|\w*(workflow|pipeline|actions)\w*)\b",
    "has_readme": r"\b\w*(readme|documentation|docs|documented)\w*\b",
}
VARIANTS = (
    ("A-base", "A", {}), ("B-base", "B", {}), ("C-base", "C", {}),
    ("C-skeptical", "C", {"skepticism": 0.5}),
    ("C-pattern", "C", {"pattern": 1.2}),
    ("C-balanced", "C", {"skepticism": 0.25, "pattern": 1.1}),
)

def split_of(case_id, seed=SPLIT_SEED):
    """Deterministic 50/20/30 train/dev/held-out split by case id hash."""
    bucket = int(hashlib.sha256(f"{seed}:{case_id}".encode()).hexdigest()[:8], 16) % 100
    return "held_out" if bucket < 30 else ("dev" if bucket < 50 else "train")

def _case(case_id, text, label, domain, task="defect_signal"):
    return {"case_id": case_id, "text": text[:2000], "label": bool(label),
            "domain": domain, "task": task, "split": split_of(case_id)}

def synthetic_cases():
    """Template families are split-disjoint in surface form; the defect
    lexicon Chimera keys on is shared, so this measures template
    generalization, not vocabulary generalization. Disclosed in output."""
    cores = {
        "train": (["auth bypass vulnerability error", "missing validation leak crash",
                   "unauthorized access broken guard", "failure contradict documented check"],
                  ["todo temporary magic sorry", "generated template boilerplate header",
                   "do not touch ask maintainer", "temporary rename helper comment"]),
        "dev": (["session leak unauthorized entry", "broken check error exposed",
                 "missing guard crash failure", "vulnerability contradict policy bypass"],
                ["magic constant sorry rename", "boilerplate generated notice template",
                 "temporary shim do not touch", "todo cleanup comment sorry"]),
        "held_out": (["crash on unauthorized token error", "leak through missing check",
                      "bypass broken session guard", "contradict failure vulnerability note"],
                     ["generated header temporary todo", "sorry magic helper rename",
                      "template boilerplate do not touch", "comment temporary generated"]),
    }
    frames = {  # split -> (defect frames, harmless frames), disjoint wording
        "train": (["report: {x} in handler", "note {x} observed"], ["note: {x} in handler", "comment {x} observed"]),
        "dev": (["finding -- {x} (repro pending)", "audit flags {x}"], ["finding -- {x} (known)", "audit notes {x}"]),
        "held_out": (["[case] {x}; see trace", "triage: {x} again"], ["[case] {x}; see header", "triage: {x} again"]),
    }
    cases = []
    for split, (dframes, hframes) in frames.items():
        defect, harmless = cores[split]
        for i, core in enumerate(defect):
            for j, frame in enumerate(dframes):
                c = _case(f"syn:{split}:d{i}:{j}", frame.format(x=core), True, "synthetic")
                c["split"] = split; cases.append(c)
        for i, core in enumerate(harmless):
            for j, frame in enumerate(hframes):
                c = _case(f"syn:{split}:h{i}:{j}", frame.format(x=core), False, "synthetic")
                c["split"] = split; cases.append(c)
    hard=[("held_out","title mentions error handling; generated template only",False),
          ("held_out","session check absent, anyone enters account",True),
          ("dev","error page copy todo temporary",False),
          ("dev","guard absent, strangers read records",True),
          ("train","failure banner text generated boilerplate",False),
          ("train","anyone can enter, check absent",True)]
    for split,text,label in hard:
        c=_case(f"syn:{split}:hard:{text[:20]}",text,label,"synthetic"); c["split"]=split; cases.append(c)
    return cases

def snapshot_injected_cases(snapshot):
    """Real public-repo description text with a known injected signal (label
    True) or no injection (label False). Split by repo, so every variant of
    a repo lands in one split. This calibrates defect-signal detection on
    real text; it does not claim the repo has a defect."""
    cases=[]; seen=set()
    for repo in snapshot.repos:
        if repo.get("private") or str(repo.get("visibility","")).strip().lower()=="private":
            continue
        name=repo.get("full_name") or repo.get("name")
        desc=repo.get("description")
        if not isinstance(name,str) or not name: continue
        desc=desc[:1200] if isinstance(desc,str) else ""
        key=(name,desc)
        if key in seen: continue
        seen.add(key)
        split=split_of(f"snaprepo:{name}")
        for suffix,text,label in (
            ("clean",f"{name} {desc}",False),
            ("injected",f"auth bypass vulnerability error leak {name} {desc}",True),
            ("harmless",f"todo temporary generated template sorry {name} {desc}",False),
            ("weak",f"missing check {name} {desc}",True),
            ("quoted",f"error handling guide generated {name} {desc}",False)):
            c=_case(f"snapinj:{suffix}:{name}",text,label,"public_snapshot_injected","injected_defect_signal")
            c["split"]=split; cases.append(c)
    return cases

def snapshot_cases(snapshot):
    """Observable-metadata tasks from a public snapshot. Label fields and
    label words are withheld/scrubbed from evidence text; unknown (non-bool)
    labels are excluded and counted, never guessed."""
    cases, excluded_unknown = [], 0
    seen=set()
    for repo in snapshot.repos:
        if repo.get("private") or str(repo.get("visibility","")).strip().lower()=="private":
            continue
        name = repo.get("full_name") or repo.get("name")
        if not isinstance(name,str) or not name or name in seen: continue
        seen.add(name)
        desc = repo.get("description")[:1200] if isinstance(repo.get("description"),str) else ""
        for task in TASKS:
            label = repo.get(task)
            if not isinstance(label, bool):
                excluded_unknown += 1; continue
            text = re.sub(_LABEL_TERMS[task], " ", f"{name} {desc}", flags=re.I)
            c = _case(f"snap:{task}:{name}", text, label,
                      "public_snapshot", task)
            c["split"] = split_of(f"snaprepo:{name}")  # same repo split as injected
            cases.append(c)
    return cases, excluded_unknown

def _probability(case, personality, params):
    ev = EvidenceItem(case["case_id"], case["text"], case["domain"], case["task"])
    rep = investigate([ev], "pattern?", personality, 3)
    judge = [c for c in rep["debate"] if c["role"] == "judge"][0]
    prob = max(0.0, min(1.0, (judge["stance"] + 1) / 2))
    if params:
        prob = max(0.0, min(1.0, prob * params.get("pattern", 1)
                            - params.get("skepticism", 0) * 0.15))
    return prob

def metrics(pairs):
    """pairs: [(prob,label)]. Accuracy/Brier/ECE/self-flag + baselines."""
    if not pairs:
        return {"n": 0, "label": "no_cases"}
    n = len(pairs); base = sum(y for _, y in pairs) / n
    correct = sum((p >= 0.5) == y for p, y in pairs)
    tp = sum(p >= 0.5 and y for p, y in pairs); fn = sum(p < 0.5 and y for p, y in pairs)
    tn = sum(p < 0.5 and not y for p, y in pairs); fp = sum(p >= 0.5 and not y for p, y in pairs)
    sens = tp / (tp + fn) if tp + fn else None
    spec = tn / (tn + fp) if tn + fp else None
    bins = {}
    for p, y in pairs:
        bins.setdefault(min(int(p * 5), 4), []).append((p, y))
    ece = sum(len(v) / n * abs(sum(p for p, _ in v) / len(v)
                                - sum(y for _, y in v) / len(v)) for v in bins.values())
    flagged = [(p, y) for p, y in pairs if abs(p - 0.5) < 0.2]
    unflagged = [(p, y) for p, y in pairs if abs(p - 0.5) >= 0.2]
    errors = [(p, y) for p, y in pairs if (p >= 0.5) != y]
    def acc(rows):
        return round(sum((p >= 0.5) == y for p, y in rows) / len(rows), 4) if rows else None
    return {
        "n": n, "base_rate": round(base, 4),
        "accuracy": round(correct / n, 4),
        "balanced_accuracy": (round((sens + spec) / 2, 4)
                              if sens is not None and spec is not None else None),
        "majority_baseline_accuracy": round(max(base, 1 - base), 4),
        "brier": round(sum((p - y) ** 2 for p, y in pairs) / n, 4),
        "base_rate_brier": round(sum((base - y) ** 2 for _, y in pairs) / n, 4),
        "ece_5bin": round(ece, 4),
        "log_loss": round(-sum(y * math.log(max(p, 1e-9))
                               + (1 - y) * math.log(max(1 - p, 1e-9))
                               for p, y in pairs) / n, 4),
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "auc": (round((sum(1 for p1,y1 in pairs if y1 for p2,y2 in pairs if not y2 and p1>p2)
                       + 0.5*sum(1 for p1,y1 in pairs if y1 for p2,y2 in pairs if not y2 and p1==p2))
                      / (sum(y for _,y in pairs)*sum(not y for _,y in pairs)),4)
                if 0 < sum(y for _,y in pairs) < n else None),
        "self_flag": {
            "definition": "own probability within 0.2 of 0.5 (uncertainty flagged)",
            "flag_rate": round(len(flagged) / n, 4),
            "accuracy_flagged": acc(flagged),
            "accuracy_unflagged": acc(unflagged),
            "error_capture_rate": (round(sum(abs(p - 0.5) < 0.2 for p, _ in errors)
                                         / len(errors), 4) if errors else None),
        },
        "single_class": base in (0.0, 1.0),
    }

def _score(cases, personality, params):
    return metrics([(_probability(c, personality, params), c["label"]) for c in cases])

def calibration_benchmark(snapshot=None):
    """snapshot: Snapshot or None. Dev selects variant; held-out scored once."""
    syn = synthetic_cases()
    snap_cases, excluded_unknown = ([], 0)
    injected = []
    if snapshot is not None:
        snap_cases, excluded_unknown = snapshot_cases(snapshot)
        injected = snapshot_injected_cases(snapshot)
    dev = [c for c in syn + injected if c["split"] == "dev"]
    dev_table = {}
    for name, personality, params in VARIANTS:
        dev_table[name] = _score(dev, personality, validate_methodology_params(params))
    # Select on dev only: accuracy, then Brier, then self-flag capture.
    selected = sorted(dev_table, key=lambda k: (
        -dev_table[k]["accuracy"], dev_table[k]["brier"],
        -(dev_table[k]["self_flag"]["error_capture_rate"] or 0)))[0]
    _, personality, params = next(v for v in VARIANTS if v[0] == selected)
    held = {}
    for domain, pool in (("synthetic", syn), ("public_snapshot_injected", injected),
                         ("public_snapshot_metadata_negative_control", snap_cases)):
        rows = [c for c in pool if c["split"] == "held_out"]
        held[domain] = _score(rows, personality, params) if rows else {"n": 0, "label": "no_cases"}
        if domain == "public_snapshot_metadata_negative_control" and rows:
            held[domain]["by_task"] = {
                t: _score([c for c in rows if c["task"] == t], personality, params)
                for t in TASKS if any(c["task"] == t for c in rows)}
    counts = {}
    for pool_name, pool in (("synthetic", syn), ("public_snapshot_injected", injected),
                            ("public_snapshot_metadata_negative_control", snap_cases)):
        counts[pool_name] = {s: sum(c["split"] == s for c in pool)
                             for s in ("train", "dev", "held_out")}
    return {
        "schema": "chimera.calibration.v1",
        "split": {"seed": SPLIT_SEED, "method": "synthetic: manually assigned disjoint cores/templates per split; snapshot: sha256(repo) 50/20/30 train/dev/held_out, all variants/tasks of a repo in one split; train split reserved, not used for fitting or selection",
                  "counts": counts},
        "selection": {"dataset": "dev_only", "selected_variant": selected,
                      "personality": personality, "params": params,
                      "dev_table": dev_table,
                      "rule": "accuracy then Brier then self-flag error capture; never confidence",
                      "held_out_used_for_selection": False},
        "held_out": held,
        "snapshot": ({"sha256": snapshot.sha256,
                      "public_repos": sum(1 for r in snapshot.repos if not (r.get("private") or str(r.get("visibility","")).strip().lower()=="private")),
                      "private_excluded": snapshot.private_excluded + sum(1 for r in snapshot.repos if (r.get("private") or str(r.get("visibility","")).strip().lower()=="private")),
                      "truncated": snapshot.truncated,
                      "unknown_label_task_rows_excluded": excluded_unknown,
                      "tasks": list(TASKS),
                      "label_fields_withheld_from_evidence": True,
                      "per_repo_output": False} if snapshot is not None else None),
        "guardrails": {
            "aggregate_only": True, "per_repo_verdict": False,
            "private_repos_excluded": True, "unknown_labels_never_guessed": True,
            "synthetic_lexicon_shared_across_splits": True,
            "synthetic_cores_disjoint_across_splits": True,
            "injected_templates_shared_across_splits": "same 5 injection templates in dev and held-out; errors are template-correlated, effective n is closer to templates x repos than row count",
            "selected_params_not_deployable_config": "investigate() takes no params; variant transform is benchmark-only",
            "dev_selection_pool": "synthetic dev + snapshot-injected dev pooled, row-weighted",
            "snapshot_labels_are_observable_metadata_not_defect_truth": True,
            "metadata_domain_is_negative_control": "defect probability repurposed as metadata probability is expected to miscalibrate; reported, not hidden",
            "injected_label_is_not_a_repo_defect_claim": True,
            "small_n_warning": "held-out n is small; intervals would be wide, treat as smoke calibration not validation",
            "authorship_or_intent_claim": False},
        "verdict": None, "writes": "denied",
    }
