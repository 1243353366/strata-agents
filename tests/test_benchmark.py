import json, unittest
from strata.benchmark import *
from strata.knowledge import Snapshot
REPOS=[{"name":f"repo-{i}","full_name":f"owner/repo-{i}",
        "description":"evidence provenance audit tool" if i%2 else "garden planner notes",
        "language":"Python","has_tests":i%3==0,"has_ci":i%4==0,"has_readme":True}
       for i in range(30)]+[{"name":"secret","private":True,"has_tests":True}]
class Benchmark(unittest.TestCase):
 def test_split_deterministic_disjoint(self):
  ids=[f"case-{i}" for i in range(200)]
  self.assertEqual([split_of(i) for i in ids],[split_of(i) for i in ids])
  self.assertEqual({split_of(i) for i in ids},{"train","dev","held_out"})
 def test_metrics_baselines_self_flag(self):
  m=metrics([(0.9,True),(0.1,False),(0.5,True),(0.5,False)])
  self.assertEqual(m["accuracy"],0.75); self.assertLess(m["brier"],m["base_rate_brier"]+0.2)
  self.assertEqual(m["self_flag"]["flag_rate"],0.5)
  self.assertEqual(metrics([])["n"],0)
 def test_synthetic_only(self):
  r=calibration_benchmark(); json.dumps(r,allow_nan=False)
  self.assertIsNone(r["verdict"]); self.assertFalse(r["selection"]["held_out_used_for_selection"])
  self.assertGreater(r["held_out"]["synthetic"]["n"],0)
  self.assertEqual(r["held_out"]["public_snapshot_injected"]["n"],0)
 def test_snapshot_private_excluded_aggregate_only(self):
  snap=Snapshot.from_repos(REPOS,"test")
  r=calibration_benchmark(snap); blob=json.dumps(r)
  self.assertEqual(r["snapshot"]["private_excluded"],1)
  self.assertNotIn("repo-1",blob); self.assertNotIn("secret",blob)
  self.assertGreater(r["held_out"]["public_snapshot_injected"]["n"],0)
  self.assertIn("negative_control",blob)
 def test_injected_split_by_repo(self):
  snap=Snapshot.from_repos(REPOS,"test"); cases=snapshot_injected_cases(snap)
  by={}
  for c in cases: by.setdefault(c["case_id"].split(":",2)[2],set()).add(c["split"])
  self.assertTrue(all(len(v)==1 for v in by.values()))
 def test_label_words_scrubbed_unknown_excluded(self):
  snap=Snapshot.from_repos([{"name":"x","description":"tests ci readme tool",
                             "has_tests":True,"has_ci":None,"has_readme":False}],"t")
  cases,excluded=snapshot_cases(snap)
  self.assertEqual(excluded,1)
  for c in cases: self.assertNotIn(c["task"].split("_")[1],c["text"].lower().split())
if __name__=="__main__": unittest.main()
class BenchmarkReviewRegressions(unittest.TestCase):
 def test_synthetic_cores_disjoint(self):
  by={}
  for c in synthetic_cases(): by.setdefault(c["split"],set()).add(c["text"])
  self.assertFalse(by["dev"] & by["held_out"]); self.assertFalse(by["train"] & by["held_out"])
 def test_private_direct_snapshot_excluded(self):
  snap=Snapshot([{"name":"pub","description":"tool","has_tests":True,"has_ci":True,"has_readme":True},
                 {"name":"priv","description":"auth bypass error","private":True,
                  "has_tests":True,"has_ci":True,"has_readme":True}],"t","x")
  cases,_=snapshot_cases(snap); inj=snapshot_injected_cases(snap)
  self.assertTrue(all("priv" not in c["case_id"] for c in cases+inj))
 def test_metadata_split_by_repo(self):
  snap=Snapshot.from_repos(REPOS,"t"); cases,_=snapshot_cases(snap)
  by={}
  for c in cases: by.setdefault(c["case_id"].split(":",2)[2],set()).add(c["split"])
  self.assertTrue(all(len(v)==1 for v in by.values()))
 def test_long_description_injection_not_truncated(self):
  snap=Snapshot.from_repos([{"name":"x","description":"a "*3000}],"t")
  inj={c["case_id"].split(":")[1]:c for c in snapshot_injected_cases(snap)}
  self.assertIn("auth bypass",inj["injected"]["text"])
  self.assertNotEqual(inj["injected"]["text"],inj["clean"]["text"])
 def test_cli_snapshot_requires_benchmark(self):
  from strata.cli import main
  self.assertEqual(main(["chimera","--snapshot","examples/snapshot.json"]),2)
