import json, unittest
from strata.chimera import *
class Chimera(unittest.TestCase):
 def test_debate_disagrees_gradients(self):
  r=investigate(synthetic_benchmark()[0][0:1] and [e for e,_ in synthetic_benchmark()],"defect pattern?","A",5)
  roles=[c["role"] for c in r["debate"]]; self.assertEqual(roles,list(ROLES))
  stances=[c["stance"] for c in r["debate"]]; self.assertGreater(max(stances)-min(stances),0.3)
  self.assertIsNone(r["verdict"]); self.assertFalse(r["consciousness_claim"])
  json.dumps(r,allow_nan=False)
 def test_personalities_differ(self):
  ev=[e for e,_ in synthetic_benchmark()]
  a=investigate(ev,"defect?","A"); b=investigate(ev,"defect?","B")
  self.assertNotEqual(a["debate"][0]["stance"],b["debate"][0]["stance"])
 def test_curiosity_bounded_score(self):
  c=Curiosity("u","w","r","d",0.9,0.8,0.5); self.assertAlmostEqual(c.score,0.36)
  with self.assertRaises(ValueError): Curiosity("u","w","r","d",2,0,0)
 def test_epistemic_resistance(self):
  social=epistemic_update(0.9,social_disagreement=1)
  evidence=epistemic_update(0.9,contradictory_evidence=1)
  self.assertGreater(social,0.85); self.assertLess(evidence,0.4)
 def test_budget_stops(self):
  led=[Curiosity("u","w","r","d",0.1,0.1,0.1)]
  self.assertTrue(mystery_budget(led,5)["stopped"])
  self.assertEqual(mystery_budget(led,0)["spent"],0)
 def test_wrong_question_and_memory(self):
  r=investigate([EvidenceItem("e1","auth bypass error")],"quantum gardening recipes","C")
  self.assertTrue(r["wrong_question_possible"]); self.assertEqual(r["experimental_memory"]["count"],1)
 def test_benchmark_mutations(self):
  b=benchmark_all(); self.assertEqual(set(b["personalities"]),{"A","B","C"})
  self.assertTrue(b["mutations"]["selection_never_by_confidence"])
  for v in b["personalities"].values(): self.assertTrue(0<=v["accuracy"]<=1)
 def test_empty(self):
  r=investigate([],"anything","B"); self.assertEqual(r["debate"][0]["label"],"insufficient_or_contradictory")
if __name__=="__main__": unittest.main()
class ChimeraV2(unittest.TestCase):
 def test_label_allowlist_and_caps(self):
  with self.assertRaises(ValueError): Claim("judge",0,0.5,"guilty","x")
  c=Claim("judge",0,0.5,"plausible_explanation","x"*5000,["c"*500]*50,["r"*900]*50)
  self.assertEqual(len(c.claim),1000); self.assertEqual(len(c.citations),20); self.assertEqual(len(c.rationale),10)
 def test_memory_cap(self):
  m=ExperimentalMemory()
  for i in range(150): m.record_mistake("a","b","c","d")
  self.assertEqual(len(m.records),100)
 def test_cumulative_social_cap(self):
  t=BeliefTracker(0.9)
  for _ in range(100): t.update(social_disagreement=1)
  self.assertGreaterEqual(t.belief,0.84)
  t.update(contradictory_evidence=1); self.assertLess(t.belief,0.4)
 def test_budget_stopped_semantics(self):
  led=[Curiosity("u","w","r","d",0.9,0.9,0.9)]
  r=mystery_budget(led,1); self.assertTrue(r["stopped"]); self.assertEqual(r["stop_reason"],"budget_exhausted")
  self.assertEqual(mystery_budget(led,0)["stop_reason"],"zero_budget")
 def test_evidence_states_trail(self):
  self.assertEqual(evidence_trail([],[])[0]["state"],"unresolved")
  tr=evidence_trail([EvidenceItem("e","todo magic sorry")],[])[0]
  self.assertIn(tr["state"],EVIDENCE_STATES); self.assertIn("authorship",tr["not_established"])
 def test_self_conditioning_and_nonsense(self):
  r=self_conditioning_loop([EvidenceItem("e","todo magic sorry")])
  self.assertEqual(r["outcome"],"suspicion_contradicted_nonsense"); self.assertIsNone(r["verdict"])
  self.assertIn("grounded_observation",r["cycles"][0]["next_prompt"])
 def test_permissions(self):
  self.assertFalse(authorize_action("destructive",{"destructive"})["allowed"])
  self.assertFalse(authorize_action("submit_auth_modify",{"read","interact"})["allowed"])
  self.assertTrue(authorize_action("submit_auth_modify",{"submit_auth_modify"})["allowed"])
  self.assertFalse(authorize_action("read",set())["allowed"])
 def test_methodology_promote_only_improvement(self):
  r=propose_methodology_change({},{"skepticism":0.5},"test")
  self.assertEqual(r["promoted"],r["proposed"]["accuracy"]>r["current"]["accuracy"] or (r["proposed"]["accuracy"]==r["current"]["accuracy"] and r["proposed"]["brier"]<r["current"]["brier"]))
 def test_adapter_mock_and_archive(self):
  a=MockBrowserAdapter(granted={"read"})
  self.assertTrue(a.act("read","https://example.invalid")["ok"])
  self.assertFalse(a.act("destructive")["ok"])
  import tempfile
  with tempfile.TemporaryDirectory() as d:
   r=archive_report({"verdict":None},d); self.assertFalse(r["database_required"])
  self.assertFalse(BROWSER_ADAPTERS["octop"]["adopted"])
 def test_scope_expansion_denial_no_nag(self):
  s=ScopeExpansion()
  self.assertTrue(s.request("repo:new")["ask"]); self.assertFalse(s.request("repo:new")["ask"])
  s.decide("repo:new",False); r=s.request("repo:new")
  self.assertEqual(r["decision"],"denied_respected"); self.assertFalse(r["retry_nag"])
 def test_cookie_policy(self):
  self.assertTrue(COOKIE_POLICY["opt_in"]); self.assertIsNone(COOKIE_POLICY["collector"])
  self.assertIn("ip",COOKIE_POLICY["never"])
  self.assertTrue(COOKIE_POLICY["secure_when_https"]); self.assertTrue(COOKIE_POLICY["allowlist_rebuild_on_read"])
  self.assertEqual(COOKIE_POLICY["count_cap"],1000000)
 def test_methodology_params_bounded_allowlist(self):
  for bad in ({"pattern":99},{"pattern":-1},{"skepticism":2},{"evil":1},{"pattern":float("nan")},{"pattern":True},"x"):
   with self.assertRaises(ValueError): propose_methodology_change({},bad)
  with self.assertRaises(ValueError): evaluate("C",{"pattern":float("inf")})
 def test_methodology_held_out_promotion_labelled(self):
  r=propose_methodology_change({},{"skepticism":0.5},"test")
  self.assertEqual(r["promotion_dataset"],"held_out")
  self.assertTrue(r["current"]["held_out"]); self.assertTrue(r["proposed"]["held_out"])
  self.assertEqual(r["current"]["evaluation_label"],"held_out_synthetic")
  self.assertEqual(r["in_sample"]["label"],"in_sample_synthetic_not_used_for_promotion")
  self.assertFalse(r["in_sample"]["current"]["held_out"])
  self.assertEqual(benchmark_all()["mutations"]["selection_dataset"],"held_out")
 def test_strongly_supported_not_caller_labels_alone(self):
  copied=[EvidenceItem("a","auth bypass vulnerability error crash unauthorized leak","source-one"),
          EvidenceItem("b","auth bypass vulnerability error crash unauthorized leak","source-two")]
  tr=evidence_trail(copied,[])[0]
  self.assertNotEqual(tr["state"],"strongly_supported"); self.assertEqual(tr["independent_count"],1)
  distinct=[EvidenceItem("a","auth bypass vulnerability error crash unauthorized leak","source-one"),
            EvidenceItem("b","missing validation broken failure contradict bypass","source-two")]
  tr2=evidence_trail(distinct,[])[0]
  self.assertEqual(tr2["independent_count"],2)
  if tr2["state"]=="strongly_supported": self.assertIn("labels alone",tr2["independence_basis"])
 def test_scope_deny_precedence(self):
  s=ScopeExpansion(); s.decide("repo:x",True); s.decide("repo:x",False)
  self.assertEqual(s.request("repo:x")["decision"],"denied_respected")
  s.granted.add("repo:x")  # contradictory state: deny still wins in request()
  self.assertEqual(s.request("repo:x")["decision"],"denied_respected")
 def test_loop_consumes_next_prompt_or_stops(self):
  ev=[EvidenceItem("e1","auth bypass error leak"),EvidenceItem("e2","missing validation crash")]
  r=self_conditioning_loop(ev,"defect pattern?","C",budget=10,cycles=3)
  self.assertIn("stop_reason",r)
  if len(r["cycles"])>1:
   self.assertTrue(r["cycles"][0]["next_prompt_consumed"])
   self.assertEqual(r["cycles"][1]["question"],r["cycles"][0]["next_prompt"]["prompt"])
   self.assertEqual(r["cycles"][1]["prompt_source"],"previous_cycle_next_prompt")
  else:
   self.assertIsNotNone(r["stop_reason"])
 def test_js_withdrawal_cookie_curiosity_budget(self):
  import pathlib
  js=pathlib.Path(__file__).resolve().parents[1].joinpath("web/chimera.js").read_text()
  # withdrawal discards, no export/cookie path
  self.assertIn("discardOnWithdrawal",js); self.assertIn("no export, no usage cookie",js)
  self.assertIn('if(!last||!$("consent").checked)return;',js)
  # cookie allowlist rebuild + Secure + caps, no raw parsed-object reserialize
  self.assertIn("rebuildCookieCounts",js); self.assertIn("COOKIE_COUNT_CAP",js)
  self.assertIn('"; Secure"',js); self.assertNotIn("counts=JSON.parse",js)
  # curiosity computed, not hardcoded
  self.assertIn("curiosityLedger(ev,mean)",js); self.assertNotIn("0.729",js)
  self.assertIn("score_C_IxUxR:+(I*U*R)",js)
  # budget spent on attempts: increment precedes each fetch
  self.assertIn("spent++;const repo=await fetchJson",js)
  self.assertIn("spent++;const commits=await fetchJson",js)
  self.assertIn("spent++;const repos=await fetchJson",js)
  # scope deny checked before granted
  self.assertLess(js.index("scopeState.denied.has(scope))return"),js.index("scopeState.granted.has(scope))return"))
