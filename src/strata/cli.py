from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
from .contracts import ContractError
from .governance import PolicyError
from .knowledge import Snapshot, MAX_SNAPSHOT_BYTES
from .memory import MemoryStore
from .orchestrator import Orchestrator
from .chimera import investigate as chimera_investigate, benchmark_all, synthetic_benchmark

def _hash_capped(path):
    """Stream-hash with the snapshot cap checked before/during read."""
    p=Path(path)
    if p.stat().st_size>MAX_SNAPSHOT_BYTES:
        raise ContractError("snapshot exceeds 10 MiB cap")
    h=hashlib.sha256(); total=0
    with p.open("rb") as fh:
        while True:
            chunk=fh.read(65536)
            if not chunk: break
            total+=len(chunk)
            if total>MAX_SNAPSHOT_BYTES: raise ContractError("snapshot exceeds 10 MiB cap")
            h.update(chunk)
    return h.hexdigest()

DEMO_REPOS=[
 {"name":"alpha-forensics","description":"Evidence provenance, never decides verdicts","language":"Python","last_commit_at":"2026-11-03T21:00:01Z"},
 {"name":"beta-tarpit","description":"Defensive only extraction friction","language":"Python","last_commit_at":"2026-11-03T21:00:05Z"},
 {"name":"gamma-agent","description":"","language":"TypeScript","last_commit_at":"2026-11-03T21:00:09Z"},
 {"name":"delta-osint","description":"Audit correlation research","language":"Python","last_commit_at":"2026-11-03T21:00:12Z"},
 {"name":"epsilon-lab","description":"Calibration honest numbers","language":"Python","last_commit_at":"2026-11-03T21:00:20Z"},
 {"name":"zeta-private","description":"secret","language":"Python","private":True},
]
def main(argv=None):
    p=argparse.ArgumentParser(prog="strata"); sub=p.add_subparsers(dest="cmd",required=True)
    inv=sub.add_parser("investigate"); inv.add_argument("--snapshot",required=True)
    inv.add_argument("--question",required=True); inv.add_argument("--memory")
    inv.add_argument("--json",action="store_true")
    dem=sub.add_parser("demo"); dem.add_argument("--json",action="store_true"); dem.add_argument("--memory")
    clr=sub.add_parser("clear-memory"); clr.add_argument("--memory",required=True)
    ch=sub.add_parser("chimera"); ch.add_argument("--personality",choices="ABC",default="C")
    ch.add_argument("--budget",type=int,default=5); ch.add_argument("--benchmark",action="store_true")
    ch.add_argument("--json",action="store_true")
    a=p.parse_args(argv)
    try:
        if a.cmd=="chimera":
            report=benchmark_all() if a.benchmark else chimera_investigate(
                [e for e,_ in synthetic_benchmark()],"defect pattern?",a.personality,a.budget)
            print(json.dumps(report,indent=2,allow_nan=False)); return 0
        if a.cmd=="clear-memory":
            MemoryStore(a.memory).clear(); print("memory cleared"); return 0
        if a.cmd=="demo":
            snap=Snapshot.from_repos(DEMO_REPOS,"synthetic-demo")
            before=None
        else:
            before=_hash_capped(a.snapshot)
            snap=Snapshot.load(a.snapshot)
        report=Orchestrator(memory=MemoryStore(a.memory)).investigate(
            getattr(a,"question","What patterns are present in this snapshot?"), snap)
        if before is not None:
            after=_hash_capped(a.snapshot)
            report["input_unchanged"]=(before==after)
        if getattr(a,"json",False):
            print(json.dumps(report,indent=2,allow_nan=False)); return 0
        print(f"STRATA — layered agents, no verdict. verdict={report['verdict']}")
        print(f"snapshot repos={report.get('snapshot',{}).get('repos')} attempts={report['attempts']} "
              f"verified={report.get('verification',{}).get('passed')}")
        for f in report.get("interpretations",[]):
            print(f"[{f['producer']}] ({f['label']}) {f['claim']}")
            print(f"  citations={f['citations']} competing={f['competing']}")
        if report.get("escalated_to_human"): print(f"ESCALATED: {report['error']}")
        return 0
    except (ContractError,PolicyError,FileNotFoundError,RecursionError,ValueError) as e:
        print(f"error: {e}",file=sys.stderr); return 2
if __name__=="__main__": raise SystemExit(main())
