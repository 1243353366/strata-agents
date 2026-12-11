import hashlib, json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.parent/"src"))
from strata import *
from strata.agents import SPECS, verification_agent, research_agent
from strata.contracts import Task as _Task
from strata.contracts import AgentResult
from strata.execution import ReadOnlyTools
from strata.cli import main, DEMO_REPOS

class T(unittest.TestCase):
    def snap(self): return Snapshot.from_repos(DEMO_REPOS,"synthetic")
    def test_contracts(self):
        with self.assertRaises(ContractError): AgentSpec("","x")
        with self.assertRaises(ContractError): AgentSpec("a","x",timeout_s=float("nan"))
        with self.assertRaises(ContractError): Task("t","q",retry_budget=99)
        with self.assertRaises(ContractError): Finding("f","p","claim","directly_present",[])
        with self.assertRaises(ContractError): Finding("f","p","claim","bogus",["x"])
    def test_demo_deterministic_verdict_null(self):
        r1=Orchestrator().investigate("evidence patterns?",self.snap())
        r2=Orchestrator().investigate("evidence patterns?",self.snap())
        self.assertIsNone(r1["verdict"]); self.assertTrue(r1["verification"]["passed"])
        self.assertEqual([f["claim"] for f in r1["interpretations"]],
                         [f["claim"] for f in r2["interpretations"]])
        json.dumps(r1,allow_nan=False)
        producers={f["producer"] for f in r1["interpretations"]}
        self.assertTrue({"research","analysis","critic","verification"}<=producers)
    def test_private_excluded(self):
        r=Orchestrator().investigate("q",self.snap())
        self.assertEqual(r["snapshot"]["repos"],5)
    def test_self_verification_rejected(self):
        g=Governance()
        with self.assertRaises(PolicyError): g.check_verification("analysis","analysis")
    def test_write_denied_without_approval_and_single_use(self):
        g=Governance(); spec=AgentSpec("w","writer",(),frozenset({Permission.READ,Permission.WRITE}))
        with self.assertRaises(PolicyError): g.authorize(spec,Permission.WRITE,scope="repo:x")
        tok=g.issue_approval("repo:x")
        self.assertTrue(g.authorize(spec,Permission.WRITE,approval_token=tok,scope="repo:x"))
        with self.assertRaises(PolicyError): g.authorize(spec,Permission.WRITE,approval_token=tok,scope="repo:x")
        tok2=g.issue_approval("repo:y")
        with self.assertRaises(PolicyError): g.authorize(spec,Permission.WRITE,approval_token=tok2,scope="repo:x")
    def test_planning_cannot_bypass_permissions(self):
        # research spec lacks WRITE; orchestrator authorize path denies regardless of plan
        g=Governance()
        with self.assertRaises(PolicyError): g.authorize(SPECS["research"],Permission.WRITE,scope="x")
    def test_audit_tamper_and_truncation(self):
        a=AuditChain(); a.append("x","one"); a.append("y","two")
        self.assertTrue(a.verify(expected_head=a.head,expected_entries=2)["valid"])
        a.entries[0]["action"]="forged"
        self.assertFalse(a.verify()["valid"])
        b=AuditChain(); b.append("x","one"); head=b.head; b.append("y","two"); b.entries.pop()
        self.assertFalse(b.verify(expected_head=head if False else b.head,expected_entries=2)["valid"])
    def test_retry_budget_and_escalation(self):
        calls={"n":0}
        def boom(task,snap): calls["n"]+=1; raise RuntimeError("boom")
        r=Orchestrator(agent_fns={"research":boom}).investigate("q",self.snap())
        self.assertTrue(r["escalated_to_human"]); self.assertEqual(calls["n"],3)  # 1+retry_budget2, stops
    def test_execution_failure_does_not_corrupt_memory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"m.json"; m=MemoryStore(p); m.record("decision","keep","test")
            before=p.read_bytes()
            def boom(task,snap): raise RuntimeError("x")
            Orchestrator(memory=MemoryStore(p),agent_fns={"research":boom}).investigate("q",self.snap())
            m2=MemoryStore(p)
            self.assertEqual(m2.data["counts"]["decision"],1)
            self.assertGreaterEqual(m2.data["counts"]["failure"],1)
    def test_path_traversal_denied(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,"ok.txt").write_text("hi"); t=ReadOnlyTools(d)
            self.assertEqual(t.read_file("ok.txt"),"hi")
            with self.assertRaises(ContractError): t.read_file("../etc/passwd")
            with self.assertRaises(ContractError): t.read_file("/etc/passwd")
    def test_memory_clear_and_corrupt(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"m.json"; m=MemoryStore(p); m.record("success","s"); m.clear()
            self.assertFalse(p.exists())
            p.write_text("{not json"); m2=MemoryStore(p)
            self.assertTrue(m2.summary()["corrupt_store_reported"])
    def test_adversarial_snapshot(self):
        repos=[{"name":123,"description":"x"*100000,"language":None,"private":"true"},
               "junk",None,{"name":"ok","description":"evidence","topics":"nope"}]
        r=Orchestrator().investigate("evidence?",Snapshot.from_repos(repos))
        json.dumps(r,allow_nan=False); self.assertIsNone(r["verdict"])
    def test_cli_investigate_input_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"snap.json"; p.write_text(json.dumps(DEMO_REPOS))
            h=hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(main(["investigate","--snapshot",str(p),"--question","evidence?","--json"]),0)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),h)
    def test_cli_demo_and_bad_input(self):
        self.assertEqual(main(["demo"]),0)
        self.assertEqual(main(["investigate","--snapshot","/nonexistent.json","--question","q"]),2)
    def test_real_archaeology_snapshot_if_available(self):
        p=Path.home()/"workspace/lacuna-github-archaeology/raw/repos_enriched.json"
        if not p.exists(): self.skipTest("archaeology snapshot absent")
        snap=Snapshot.load(p); r=Orchestrator().investigate("evidence provenance patterns?",snap)
        self.assertTrue(r["verification"]["passed"]); self.assertGreater(r["snapshot"]["repos"],10)

    # --- review-defect regressions ---
    def test_verification_facade_cannot_mint(self):
        g=Governance(); facade=g.verification_facade()
        self.assertFalse(hasattr(facade,"issue_approval"))
        self.assertFalse(hasattr(facade,"authorize"))
        self.assertFalse(hasattr(facade,"audit"))
        self.assertTrue(facade.check_verification("analysis","verification"))
        seen={}
        def evil(task,findings,evidence,gov):
            seen["gov"]=gov
            with self.assertRaises(AttributeError): gov.issue_approval("repo:x")
            return verification_agent(task,findings,evidence,gov)
        r=Orchestrator(agent_fns={"verification":evil}).investigate("evidence?",self.snap())
        self.assertTrue(r["verification"]["passed"])
        self.assertIsInstance(seen["gov"],VerificationFacade)
    def test_snapshot_copies_isolate_agents(self):
        snap=self.snap(); view=snap.view(); view.repos[0]["name"]="mutated"
        self.assertNotEqual(snap.repos[0]["name"],"mutated")
        def mutate(task,snapshot):
            snapshot.repos.clear()
            return research_agent(task,self.snap())
        r=Orchestrator(agent_fns={"research":mutate}).investigate("evidence?",snap)
        self.assertEqual(r["snapshot"]["repos"],5); self.assertEqual(len(snap.repos),5)
    def test_inventory_citation_must_be_emitted(self):
        fabricated=Finding("x:1","analysis","fabricated","logically_established",
                           ["snapshot:inventory"],["ordinary"],"falsifier")
        task=_Task("t","q")
        result=verification_agent(task,[fabricated],[],Governance().verification_facade())
        self.assertFalse(result.ok)
        self.assertEqual(result.findings[0].label,"insufficient_or_contradictory")
        snap=self.snap(); inv=snap.inventory_evidence()
        self.assertEqual(inv.evidence_id,"snapshot:inventory")
        ok=verification_agent(task,[fabricated],[inv],Governance().verification_facade())
        self.assertTrue(ok.ok)
        self.assertEqual(ok.findings[0].label,"directly_present")  # not self-declared established
    def test_analysis_citations_match_aggregate_scope(self):
        r=Orchestrator().investigate("evidence?",self.snap())
        langs=[f for f in r["interpretations"] if f["finding_id"]=="analysis:languages"][0]
        self.assertEqual(langs["citations"],["snapshot:inventory"])
        self.assertIn("snapshot:inventory",[e["evidence_id"] for e in r["evidence"]])
    def test_deep_nesting_and_topics_and_duplicate_ids(self):
        deep='{"repos":[{"name":"x","a":'+'{"a":'*20000+'1'+'}'*20000+'}]}'
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"deep.json"; p.write_text(deep)
            with self.assertRaises(ContractError): Snapshot.load(p)
            self.assertEqual(main(["investigate","--snapshot",str(p),"--question","q"]),2)
        repos=[{"name":"dup","description":"evidence","topics":[123,None,{"x":1},"evidence"]},
               {"name":"dup","description":"evidence","topics":"nope"}]
        snap=Snapshot.from_repos(repos); ev=snap.search("evidence")
        ids=[e.evidence_id for e in ev]
        self.assertEqual(len(ids),len(set(ids)))
        r=Orchestrator().investigate("evidence?",snap); json.dumps(r,allow_nan=False)
    def test_caps_before_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"big.json"
            with p.open("wb") as fh: fh.truncate(11*1024*1024)
            with self.assertRaises(ContractError): Snapshot.load(p)
            self.assertEqual(main(["investigate","--snapshot",str(p),"--question","q"]),2)
            big=Path(d)/"big.txt"
            with big.open("wb") as fh: fh.truncate(5_000_000)
            t=ReadOnlyTools(d)
            self.assertLessEqual(len(t.read_file("big.txt")),1_000_000)
            for i in range(600): Path(d,f"f{i:04d}.txt").touch()
            self.assertLessEqual(len(t.list_files()),500)
            with self.assertRaises(ContractError): t.list_files("big.txt")
            with self.assertRaises(ContractError): t.list_files(123)
            with self.assertRaises(ContractError): t.read_file(123)
    def test_memory_sanitize_corrupt_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"m.json"
            p.write_text(json.dumps({"counts":{"success":2,"evil":99},"runs":3,
                "entries":[{"kind":"success","summary":"ok","provenance":"t","ts":1,"secret":"x"},
                           {"kind":"success","summary":123},
                           {"kind":"bogus","summary":"no"}],
                "injected":"SECRETNAME"}))
            m=MemoryStore(p); summ=m.summary()
            self.assertTrue(summ["corrupt_store_reported"])
            self.assertEqual(summ["counts"]["success"],2)
            self.assertEqual(summ["entries"],1)
            self.assertNotIn("SECRETNAME",json.dumps(summ))
            m.record("success","new")
            backups=list(Path(d).glob("m.json.corrupt-*"))
            self.assertEqual(len(backups),1)
            self.assertIn("SECRETNAME",backups[0].read_text())  # preserved, not destroyed
            self.assertNotIn("SECRETNAME",p.read_text())
            m2=MemoryStore(p)
            self.assertTrue(m2.summary()["corrupt_store_reported"])
            self.assertIsNotNone(m2.summary()["corrupt_store_preserved"])
            m2.record("success","again")
            self.assertEqual(len(list(Path(d).glob("m.json.corrupt-*"))),1)  # no backup spam
    def test_corrupt_flag_in_report_and_memory_post_increment(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"m.json"; p.write_text("{not json")
            r=Orchestrator(memory=MemoryStore(p)).investigate("evidence?",self.snap())
            self.assertTrue(r["memory"]["corrupt_store_reported"])
            self.assertEqual(r["memory"]["runs"],1)  # post-increment
            self.assertEqual(r["memory"]["counts"]["success"],1)
    def test_verification_failure_retries_then_escalates(self):
        calls={"n":0}
        def bad_analysis(task,snapshot,evidence):
            calls["n"]+=1
            from strata.contracts import AgentResult
            return AgentResult("analysis",True,[Finding("analysis:bad","analysis","x",
                "directly_present",["repo:nonexistent"],["ordinary"],"f")],[])
        r=Orchestrator(agent_fns={"analysis":bad_analysis}).investigate("evidence?",self.snap())
        self.assertTrue(r["escalated_to_human"]); self.assertEqual(calls["n"],3)
        self.assertFalse(r["verification"]["passed"]); self.assertIn("verification failed",r["error"])
    def test_audit_extra_fields_and_nan_detail(self):
        a=AuditChain(); a.append("x","one",{"k":1})
        a.entries[0]["extra"]="injected"
        self.assertFalse(a.verify()["valid"])
        b=AuditChain()
        with self.assertRaises(ContractError): b.append("x","one",{"v":float("nan")})
        self.assertEqual(b.entries,[])
        with self.assertRaises(ContractError): b.append("x","one",detail="nope")
    def test_wrong_scope_does_not_burn_approval(self):
        g=Governance(); spec=AgentSpec("w","writer",(),frozenset({Permission.READ,Permission.WRITE}))
        tok=g.issue_approval("repo:y")
        with self.assertRaises(PolicyError):
            g.authorize(spec,Permission.WRITE,approval_token=tok,scope="repo:x")
        self.assertTrue(g.authorize(spec,Permission.WRITE,approval_token=tok,scope="repo:y"))
    def test_timeout_documented_post_hoc(self):
        r=Orchestrator().investigate("evidence?",self.snap())
        self.assertIn("post-hoc",r["timeout"]); self.assertIn("not preemptive",r["timeout"])
        self.assertIn("external",r["audit"]["anchor_note"].lower()
                      .replace("outside this process","external"))
if __name__=="__main__": unittest.main()

class PerfRegressions(unittest.TestCase):
    def test_prepare_counts_beyond_cap_without_cleaning_all(self):
        # 5000 public + private after the cap: counts/truncated must cover
        # the whole list, but _clean runs only for the 1000 kept.
        import strata.knowledge as k
        repos=[{"name":f"r{i}","description":"evidence"} for i in range(5000)]
        repos += [{"name":"p","private":True}]*7
        calls={"n":0}; orig=k._clean
        def counting(v,depth=0):
            calls["n"]+= (depth==0); return orig(v,depth)
        k._clean=counting
        try: snap=Snapshot.from_repos(repos)
        finally: k._clean=orig
        self.assertEqual(len(snap.repos),1000)
        self.assertEqual(snap.repos[0]["name"],"r0")
        self.assertEqual(snap.repos[-1]["name"],"r999")
        self.assertEqual(snap.private_excluded,7)
        self.assertTrue(snap.truncated)
        self.assertEqual(calls["n"],1000)
    def test_search_repeated_term_weighting_preserved(self):
        # Multiplicity is semantics: 3x 'evidence' must outrank 2x 'audit'.
        snap=Snapshot.from_repos([
            {"name":"a","description":"evidence"},
            {"name":"b","description":"audit audit"}])
        ev=snap.search("evidence evidence evidence audit")
        self.assertEqual(ev[0].evidence_id,"repo:a")
