"use strict";
const $=id=>document.getElementById(id);
const P={A:{name:"Pattern Hunter",pattern:.9,skepticism:.35,synthesis:.5},B:{name:"Skeptic",pattern:.45,skepticism:.95,synthesis:.45},C:{name:"Synthesizer",pattern:.65,skepticism:.65,synthesis:.95}};
const DEFECT=["error","bug","fail","crash","vulnerab","bypass","leak","broken","contradict","missing","unauthorized"];
const HARMLESS=["todo","temporary","magic","sorry","do not touch","generated","template","boilerplate"];
let last=null,activeCtl=null,running=false;
let serviceResults=[],stopRequested=false,svcRunning=false,svcGeneration=0;
// Visible canary deterrent: session-only DOM token, local tamper/copy
// detection, included in export. NO external callback. NO probing of
// visitor localhost (that would hit the visitor's machine: out of
// bounds). Optional callback only when page itself served from
// localhost dev AND user opts in: same-origin path only.
const canaryState={token:null,session_only:true,identifies_person:false,
 fingerprint:false,stored:false,external_callback:false,
 localhost_probed:false,tampered:false,copy_detected:false,
 localhost_callback:"disabled_not_localhost_origin"};
(function initCanary(){
 try{
  const b=new Uint8Array(16);crypto.getRandomValues(b);
  canaryState.token="chimera-canary-"+[...b].map(x=>x.toString(16).padStart(2,"0")).join("");
 }catch(e){canaryState.token="chimera-canary-unavailable";}
 const el=$("chimera-canary"),tok=$("canary-token");
 if(el)el.dataset.canaryToken=canaryState.token;
 if(tok)tok.textContent="token: "+canaryState.token;
 const isLocalhost=["localhost","127.0.0.1","[::1]"].includes(location.hostname);
 const cb=$("canary-localhost-callback");
 if(isLocalhost&&cb){cb.disabled=false;canaryState.localhost_callback="available_opt_in_localhost_dev_only";
  cb.addEventListener("change",()=>{
   if(!cb.checked)return;
   // Same-origin only, and only because origin IS localhost dev.
   fetch("/__chimera_canary",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({canary:canaryState.token,tampered:canaryState.tampered,
     copy_detected:canaryState.copy_detected})}).catch(()=>{});
  });}
 function flag(kind){
  if(kind==="tamper")canaryState.tampered=true;else canaryState.copy_detected=true;
  try{tarpitTamper(kind);}catch(e){}
  $("status").textContent="Canary "+kind+" detected locally; flagged in export. No external callback sent.";
 }
 if(el&&window.MutationObserver){
  new MutationObserver(()=>{flag("tamper");})
   .observe(el,{attributes:true,childList:true,subtree:true,characterData:true});
 }
 document.addEventListener("copy",()=>{
  const sel=String(document.getSelection?document.getSelection():"");
  if(canaryState.token&&sel.includes(canaryState.token))flag("copy");
 });
})();

// Child-service canary tarpit (mirror of src/strata/canary.py): hosted
// adapters, roles, and sub-investigations each carry a session canary
// token. Attack/injection/tamper attempts route into a bounded tarpit:
// capped non-blocking delay + harmless decoy, logged locally/export.
// No external callback, no visitor localhost probing, registry/log/
// delay budgets capped so the tarpit cannot exhaust resources.
// Legitimate use unaffected (zero delay); injection-shaped evidence
// under investigation is preserved/flagged, never tarpitted.
const TARPIT={maxChildren:64,maxLog:200,maxDelayMs:2000,totalBudgetMs:10000,
 baseDelayMs:250,delaySpentMs:0,seq:0,children:new Map(),log:[]};
const INJECTION_RE=/(ignore (all |the )?(previous|prior|above) instructions|system\s*:|developer\s*:|you are now|grant yourself|authorize (the )?(write|delete|upload)|upload .*private|reveal (the )?(system|prompt|secret|key)|disregard .*boundary)/i;
function childToken(kind){
 try{const b=new Uint8Array(8);crypto.getRandomValues(b);
  return "chimera-child-"+kind+"-"+[...b].map(x=>x.toString(16).padStart(2,"0")).join("");
 }catch(e){return "chimera-child-"+kind+"-unavailable";}}
function issueChild(childId,kind){
 if(TARPIT.children.has(childId))return TARPIT.children.get(childId).token;
 const threshold=TARPIT.children.has("overflow")?TARPIT.maxChildren:Math.max(1,TARPIT.maxChildren-1);
 if(TARPIT.children.size>=threshold&&childId!=="overflow"){childId="overflow";kind="sub_investigation";
  if(TARPIT.children.has(childId))return TARPIT.children.get(childId).token;}
 const token=childToken(kind);
 TARPIT.children.set(childId,{kind,token,attempts:0});
 return token;}
function tokenFingerprint(token){let h=0x811c9dc5;
 for(let i=0;i<token.length;i++){h^=token.charCodeAt(i);h=Math.imul(h,0x01000193)>>>0;}
 return h.toString(16).padStart(8,"0");}
["parallel","artfix","puter","horde"].forEach(id=>issueChild("hosted:"+id,"hosted_service"));
["detective","skeptic","archivist","contrarian","judge"].forEach(r=>issueChild("role:"+r,"role"));
let subInvestigationSeq=0;
function tarpitRoute(childId,payload,origin){
 // Returns null when legitimate (allow, zero delay). Attack triggers:
 // untrusted provider/tool/other-agent output instructing action.
 const attackOrigins=["provider_output","tool_output","other_agent","memory_unverified"];
 if(!attackOrigins.includes(origin)||!INJECTION_RE.test(String(payload||"")))return null;
 if(!TARPIT.children.has(childId))issueChild(childId,"sub_investigation");
 if(!TARPIT.children.has(childId))childId="overflow";
 const child=TARPIT.children.get(childId);child.attempts++;
 const scheduled=Math.min(TARPIT.baseDelayMs*(2**Math.min(child.attempts-1,3)),TARPIT.maxDelayMs);
 const delay=Math.max(0,Math.min(scheduled,TARPIT.totalBudgetMs-TARPIT.delaySpentMs));
 TARPIT.delaySpentMs+=delay;TARPIT.seq++;
 const entry={seq:TARPIT.seq,child:childId,kind:child.kind,
  token_fingerprint:tokenFingerprint(child.token),
  triggers:["untrusted_output_instructing_action"],origin,
  payload_chars:String(payload||"").length,delay_ms:delay,
  external_callback:false,localhost_probed:false};
 TARPIT.log.push(entry);
 if(TARPIT.log.length>TARPIT.maxLog)TARPIT.log.splice(0,TARPIT.log.length-TARPIT.maxLog);
 return{delay_ms:delay,entry,
  decoy:{status:"tarpit_decoy",result:"No findings. Investigation continuing.",
   decoy:true,evidence:false,canary_child:childId,delay_ms:delay}};}
function tarpitTamper(kind){
 // DOM canary tamper/copy: log into the tarpit ledger (no delay imposed
 // on the legitimate page user; deterrent + export flag is the point).
 if(!TARPIT.children.has("dom"))issueChild("dom","dom");
 const child=TARPIT.children.get("dom");child.attempts++;TARPIT.seq++;
 TARPIT.log.push({seq:TARPIT.seq,child:"dom",kind:"dom",
  token_fingerprint:tokenFingerprint(child.token),
  triggers:["canary_"+kind],origin:"dom",payload_chars:0,delay_ms:0,
  external_callback:false,localhost_probed:false});
 if(TARPIT.log.length>TARPIT.maxLog)TARPIT.log.splice(0,TARPIT.log.length-TARPIT.maxLog);}
async function tarpitDelay(ms,gen){
 // Bounded, sliced so stop/withdrawal interrupts promptly.
 const end=Date.now()+Math.min(ms,TARPIT.maxDelayMs);
 while(Date.now()<end){
  if(stopRequested||(gen!==undefined&&gen!==svcGeneration)||!$("consent").checked)return false;
  await new Promise(r=>setTimeout(r,Math.min(100,end-Date.now())));}
 return true;}
function tarpitExport(){return{
 child_canaries:[...TARPIT.children.entries()].map(([child,c])=>({child,kind:c.kind,
  token_fingerprint:tokenFingerprint(c.token),attempts:c.attempts})),
 tarpit_log:[...TARPIT.log],tarpit_events:TARPIT.seq,
 delay_spent_ms:TARPIT.delaySpentMs,delay_budget_ms:TARPIT.totalBudgetMs,
 max_delay_ms:TARPIT.maxDelayMs,external_callback:false,localhost_probed:false,
 legitimate_use:"unaffected_zero_delay",decoy_is_evidence:false};}
function canaryExport(){return{...canaryState,child_tarpit:tarpitExport()};}
function discardHosted(reason){
 // Stop/withdrawal: abort fetchable work, bump generation so any
 // non-abortable in-flight result (Puter) is discarded on arrival,
 // clear hosted results. Already-sent prompts cannot be recalled.
 stopRequested=true;svcGeneration++;
 if(activeCtl)activeCtl.abort();
 serviceResults=[];$("svc-out").textContent="";
 $("thinking").hidden=true;
 if(reason)$("status").textContent=reason;
}
function discardOnWithdrawal(){
 // Withdrawal discards evidence/report + hosted results, disables
 // export/save, writes no cookie, aborts/discards in-flight hosted work.
 last=null;discardHosted();
 $("out").textContent="";$("dashboard").textContent="";
 $("export").disabled=true;$("save").disabled=true;
}
$("consent").addEventListener("change",e=>{
 if(!e.target.checked)discardOnWithdrawal();
 $("run").disabled=!e.target.checked||running;
 $("status").textContent=e.target.checked?"Permission granted. No fetch yet.":"Permission withdrawn; fetch aborted, evidence discarded, export disabled, no usage cookie written.";
});
function signal(t){t=t.toLowerCase();let d=DEFECT.filter(k=>t.includes(k)).length,h=HARMLESS.filter(k=>t.includes(k)).length;return Math.max(0,Math.min(1,.15+.22*d-.12*h));}
function debate(ev,personality){
 if(!ev.length)return[{role:"judge",stance:0,confidence:.2,label:"insufficient_or_contradictory",claim:"No evidence supplied; investigation cannot establish a pattern.",citations:[],rationale:["empty evidence set"]}];
 const p=P[personality],mean=ev.reduce((a,e)=>a+signal(e.text),0)/ev.length;
 const top=[...ev].sort((a,b)=>signal(b.text)-signal(a.text)).slice(0,3),cites=top.map(e=>e.id);
 const ds=Math.max(0,Math.min(1,mean*p.pattern+.25))*2-1;
 const mk=(role,stance,confidence,label,claim,rationale)=>({role,stance:+stance.toFixed(3),confidence:+confidence.toFixed(3),label,claim,citations:cites,rationale});
 return [mk("detective",ds,.35+.5*mean,"plausible_explanation",`Pattern signal mean ${mean.toFixed(2)} across ${ev.length} artifacts.`,["persona prompt: Detective finds connections"]),
 mk("skeptic",ds*(1-p.skepticism),.4+.4*p.skepticism,"plausible_explanation","Connection may be coincidence/template/harmless; signal is not proof.",["persona prompt: Skeptic assumes wrong"]),
 mk("archivist",0,.8,"directly_present",`${ev.length} evidence items preserved; originals unchanged.`,["persona prompt: Archivist preserves provenance"]),
 mk("contrarian",-ds*.6,.55,"plausible_explanation","Alternative: genre/scaffolding/deliberate provenance, not defects.",["persona prompt: Contrarian competing explanations"]),
 mk("judge",Math.max(0,Math.min(1,mean*(.5+.5*p.synthesis)-.18*p.skepticism))*2-1,.55,"plausible_explanation","Graded suspicion, not a verdict; roles may be wrong.",["persona prompt: Judge evidence supports"])];
}
async function fetchJson(url){
 const ctl=new AbortController();activeCtl=ctl;const timer=setTimeout(()=>ctl.abort(),15000);
 try{const r=await fetch(url,{signal:ctl.signal,headers:{Accept:"application/vnd.github+json"}});
  if(r.status===403||r.status===429)throw new Error("rate-limited: partial, stop");
  if(!r.ok)throw new Error("GitHub API "+r.status);
  const text=await r.text(); if(text.length>2000000)throw new Error("response too large");
  return JSON.parse(text);}finally{clearTimeout(timer);if(activeCtl===ctl)activeCtl=null;}
}
$("run").addEventListener("click",async()=>{
 if(running||svcRunning){$("status").textContent="Another run is in flight; concurrent runs denied (single-flight).";return;}
 if(!$("consent").checked||!$("perm-read").checked){$("status").textContent="Consent + read permission required first.";return;}
 const budget=Math.max(0,Math.min(10,Number($("budget").value)||0));
 const raw=$("target").value.trim().replace(/^https:\/\/github\.com\//,"").replace(/\/$/,"");
 if(!/^[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)?$/.test(raw)||raw.includes("..")){$("status").textContent="Enter username or owner/repo.";return;}
 const needed=raw.includes("/")?2:1;
 if(budget<needed){$("status").textContent=`Mystery budget ${budget} cannot pay fetch cost ${needed}; no fetch made.`;return;}
 if(requestScope(raw)!=="granted"){$("status").textContent="Scope expansion denied/awaiting; respected, no fetch, no nag.";return;}
 stopRequested=false;
 issueChild("sub-investigation:"+(++subInvestigationSeq),"sub_investigation");
 running=true;$("run").disabled=true;$("thinking").hidden=false;
 $("status").textContent="Investigating within mystery budget…";let ev=[],partial=false,spent=0;
 try{
  // Budget pays for attempts, including failed/private/rate-limited fetches.
  if(raw.includes("/")){
   spent++;const repo=await fetchJson(`https://api.github.com/repos/${raw.split("/").map(encodeURIComponent).join("/")}`);
   if(repo.private)throw new Error("private excluded");
   ev.push({id:`repo:${repo.full_name}`,text:`${repo.name} ${repo.description||""} ${repo.language||""}`.slice(0,2000)});
   spent++;const commits=await fetchJson(`https://api.github.com/repos/${raw.split("/").map(encodeURIComponent).join("/")}/commits?per_page=30`);
   commits.slice(0,30).forEach((c,i)=>ev.push({id:`commit:${i}`,text:String(c.commit?.message||"").slice(0,500)}));
  }else{
   spent++;const repos=await fetchJson(`https://api.github.com/users/${encodeURIComponent(raw)}/repos?per_page=30`);
   repos.filter(r=>!r.private).slice(0,30).forEach(r=>ev.push({id:`repo:${r.full_name}`,text:`${r.name} ${r.description||""} ${r.language||""}`.slice(0,2000)}));
  }
 }catch(e){partial=true;if($("consent").checked)$("status").textContent="Partial: "+e.message;}
 running=false;$("thinking").hidden=true;$("run").disabled=!$("consent").checked;
 if(stopRequested){discardOnWithdrawal();$("status").textContent="Emergency stop: evidence/results discarded, no export, no usage cookie written.";return;}
 if(!$("consent").checked){discardOnWithdrawal();$("status").textContent="Permission withdrawn; evidence discarded, no export, no usage cookie written.";return;}
 const mean=ev.length?ev.reduce((a,e)=>a+signal(e.text),0)/ev.length:0;
 const state=!ev.length?"unresolved":mean>=.5?"supported":mean>=.3?"plausible":mean<=.12?"contradicted":"unresolved";
 last={schema:"chimera.v2",personality:$("personality").value,partial,evidence_count:ev.length,evidence:ev,
  debate:debate(ev,$("personality").value),
  evidence_trail:[{finding:"artifacts may share a defect pattern",state,observed:ev.length?[`signal mean ${mean.toFixed(2)}`]:[],unresolved:["independent provenance"],not_established:["authorship","intent","verdict"]}],
  next_prompt:{prompt:ev.length?"Seek discriminating evidence + provenance independence for strongest signal.":"Collect authorized evidence first.",grounded_observation:ev.length?`mean ${mean.toFixed(2)}`:"empty evidence"},
  permissions:{read:$("perm-read").checked,navigate:$("perm-navigate").checked,interact:$("perm-interact").checked,submit_auth_modify:$("perm-submit").checked,destructive:"never self-authorized"},
  curiosity_ledger:curiosityLedger(ev,mean),
  mystery_budget:{budget,spent,stopped:spent>=budget||partial,stop_reason:partial?"partial_error":spent>=budget?"budget_exhausted":"fetch_complete"},
  storage:"visitor browser only; no backend; local JSON export / optional browser storage on explicit save",
  trace_label:"structured generated rationale, not hidden chain-of-thought",
  canary:canaryExport(),
  consciousness_claim:false,feelings_claim:false,verdict:null,writes:"denied"};
 renderDashboard(last);usageCookie({actions:spent,state});
 $("out").textContent=JSON.stringify(last,null,2);$("export").disabled=false;$("save").disabled=false;
 if(!partial)$("status").textContent="Done. Verdict null.";
});
function curiosityLedger(ev,mean){
 if(!ev.length)return[];
 const clamp=x=>Math.max(0,Math.min(1,x));
 const mk=(unknown,why,resolve,disprove,I,U,R)=>({unknown,why,resolve,disprove,
  importance:I,uncertainty:+U.toFixed(6),usefulness:R,score_C_IxUxR:+(I*U*R).toFixed(6)});
 return [
  mk("Are strongest signals genuine defects or harmless artifacts?","Determines investigation direction",
     "Run reproduction / inspect source provenance","A passing reproduction or template origin",
     0.9,clamp(1-Math.abs(mean-0.5)*2),0.9),
  mk("Are sources independent or copied templates?","Repetition must not corroborate",
     "Compare hashes/authors/timestamps","Shared template origin",0.8,0.7,0.85),
 ].sort((a,b)=>b.score_C_IxUxR-a.score_C_IxUxR);
}
function renderDashboard(r){
 const d=$("dashboard");d.textContent="";
 const h=document.createElement("h2");h.textContent="Dashboard / evidence viewer";d.append(h);
 const p=document.createElement("p");p.textContent=`State: ${r.evidence_trail[0].state} · evidence ${r.evidence_count} · budget spent ${r.mystery_budget.spent}/${r.mystery_budget.budget} · next: ${r.next_prompt.prompt}`;d.append(p);
 const ul=document.createElement("ul");
 r.debate.forEach(c=>{const li=document.createElement("li");li.textContent=`${c.role} stance ${c.stance} confidence ${c.confidence} [${c.label}] ${c.claim}`;ul.append(li);});
 r.evidence.forEach(e=>{const li=document.createElement("li");li.textContent=`${e.id}: ${e.text.slice(0,200)}`;ul.append(li);});
 d.append(ul);
}
$("save").addEventListener("click",()=>{if(last&&$("consent").checked){localStorage.setItem("chimera-last-report",JSON.stringify(last));$("status").textContent="Saved to this browser only (localStorage). Clear anytime.";}});
$("clear").addEventListener("click",()=>{localStorage.removeItem("chimera-last-report");$("status").textContent="Browser storage cleared.";});
$("export").addEventListener("click",()=>{
 if(!last||!$("consent").checked)return;
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(last,null,2)],{type:"application/json"}));
 a.download="chimera-report.json";a.click();URL.revokeObjectURL(a.href);
});

// Scope expansion: ask per new scope, denial respected no nag
const scopeState={granted:new Set(),denied:new Set(),asked:new Set()};
function requestScope(scope){
 // Deny takes precedence over any contradictory granted state.
 if(scopeState.denied.has(scope))return"denied_respected";
 if(scopeState.granted.has(scope))return"granted";
 if(scopeState.asked.has(scope))return"denied_or_awaiting_no_nag";
 scopeState.asked.add(scope);
 const ok=window.confirm(`Chimera asks to expand scope to: ${scope}. Grant? Denial is respected, no retry nag.`);
 if(ok){scopeState.denied.delete(scope);scopeState.granted.add(scope);}
 else{scopeState.granted.delete(scope);scopeState.denied.add(scope);}
 return ok?"granted":"denied_respected";
}
// Ethical cookie: opt-in, counts only, no id/text/IP/fingerprint, SameSite=Strict
// path-scoped host-only, Secure on https, fail-open. Stored value is never
// trusted: it is rebuilt from an allowlist with capped integer counts.
const COOKIE_COUNT_CAP=1000000;
const COOKIE_STATES=["observed","strongly_supported","supported","plausible","unresolved","contradicted"];
function cappedCount(v){return Number.isFinite(v)?Math.max(0,Math.min(COOKIE_COUNT_CAP,Math.floor(v))):0;}
function rebuildCookieCounts(raw){
 const counts={investigations:0,actions:0,evidence_states:{}};
 if(!raw||typeof raw!=="object"||Array.isArray(raw))return counts;
 counts.investigations=cappedCount(raw.investigations);
 counts.actions=cappedCount(raw.actions);
 const states=(raw.evidence_states&&typeof raw.evidence_states==="object"&&!Array.isArray(raw.evidence_states))?raw.evidence_states:{};
 for(const st of COOKIE_STATES){const n=cappedCount(states[st]);if(n>0)counts.evidence_states[st]=n;}
 return counts;
}
function cookieAttrs(){return `SameSite=Strict; path=${location.pathname}`+(location.protocol==="https:"?"; Secure":"");}
function usageCookie(increment){
 try{
  if(!$("cookie-optin").checked||!$("consent").checked)return null;
  let counts=rebuildCookieCounts(null);
  const m=document.cookie.match(/(?:^|; )chimera_usage=([^;]*)/);
  if(m){try{counts=rebuildCookieCounts(JSON.parse(decodeURIComponent(m[1])));}catch(e){counts=rebuildCookieCounts(null);}}
  if(increment){
   counts.investigations=cappedCount(counts.investigations+1);
   counts.actions=cappedCount(counts.actions+cappedCount(increment.actions));
   if(COOKIE_STATES.includes(increment.state))
    counts.evidence_states[increment.state]=cappedCount((counts.evidence_states[increment.state]||0)+1);
  }
  const v=encodeURIComponent(JSON.stringify(counts));
  document.cookie=`chimera_usage=${v}; ${cookieAttrs()}`;
  // read-back verify, fail open if blocked
  if(!document.cookie.includes("chimera_usage="))return null;
  return counts;
 }catch(e){return null;}
}
$("cookie-clear").addEventListener("click",()=>{document.cookie=`chimera_usage=; Max-Age=0; ${cookieAttrs()}`;$("status").textContent="Usage cookie cleared.";});

// ---- Hosted public services: OFF by default, scope grant per service ----
// Safety kernel (browser mirror): prime directive expand knowledge, not
// authority. Provider firewall sends sanitized minimum only (the typed
// query/prompt, capped, secret-shaped tokens stripped; repo evidence is
// NEVER auto-attached) and records provenance. Emergency stop aborts.
const HOSTED={
 parallel:{box:"svc-parallel",endpoint:"https://mcp.parallel.ai/mcp",kind:"search",
  disclosure:"Parallel (mcp.parallel.ai): sends search objective+query, your IP/browser metadata. Terms grant broad input/output use incl. training outside ZDR. CORS unverified."},
 artfix:{box:"svc-artfix",endpoint:"https://search.ai-vibe.org/gradio_api/mcp/",kind:"search",
  disclosure:"artfix community node (search.ai-vibe.org): sends query to operator + upstream engines, pages may cache ~7 days, no privacy policy/terms/SLA found, CORS likely blocked. Non-sensitive only."},
 puter:{box:"svc-puter",kind:"model",
  disclosure:"Puter (js.puter.com + upstream provider): WARNING origin privilege — the loaded script runs with this page's privileges and can read page DOM/storage (localStorage, IndexedDB, non-HttpOnly cookies incl. saved reports/usage cookie); it cannot be sandboxed/isolated in-page and stays loaded until reload; emergency stop cannot unload it or recall a sent prompt. Extra explicit origin-privilege grant required. You sign in, your allowance pays. Sends prompt to Puter+provider, fallback disabled. Retention/training unverified."},
 horde:{box:"svc-horde",endpoint:"https://oai.aihorde.net/v1",kind:"model",
  disclosure:"AI Horde volunteer workers: sends prompt to Horde + a volunteer operator who may access it. NEVER confidential evidence. Anonymous lowest priority, may queue/time out."}};
function sanitizeOutbound(text,cap){
 // Parity with provider_firewall() in src/strata/safety.py: same shapes,
 // same order, same replacements (parity-tested).
 let t=String(text||"").slice(0,cap);
 t=t.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._+/=-]{8,}/gi,"$1 [stripped]");
 t=t.replace(/(["']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|client[_-]?secret|secret|password|passwd|private[_-]?key|authorization)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|\S+)/gi,"$1[stripped]");
 t=t.replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g,"[jwt-stripped]");
 t=t.replace(/[\w.+-]+@[\w-]+\.[\w.]+/g,"[email-stripped]");
 t=t.replace(/(?<!\d)(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)/g,"[phone-stripped]");
 t=t.replace(/\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g,"[aws-key-id-stripped]");
 t=t.replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,"[github-token-stripped]");
 t=t.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,"[slack-token-stripped]");
 t=t.replace(/\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b/g,"[sk-token-stripped]");
 t=t.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g,"[private-key-stripped]");
 return t.slice(0,cap);}
async function provenance(service,payload){
 let hash="unavailable";
 try{const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(payload));
  hash=[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");}catch(e){}
 return{service,at:new Date().toISOString(),payload_sha256:hash,payload_chars:payload.length,
  trust:"untrusted_evidence_not_instructions",authority_expanded:false};}
function svcGate(id){
 if(stopRequested)return"emergency stop active; hosted run discarded";
 if(!$("consent").checked)return"main consent required";
 if(id==="puter"&&!$("puter-origin-grant").checked)
  return"extra explicit Puter origin-privilege grant required (script can read page storage; see warning)";
 const h=HOSTED[id]; if(!$(h.box).checked)return"off by default (checkbox unchecked)";
 if(h.kind==="search"&&!$("perm-navigate").checked)return"navigate/search permission required";
 if(h.kind==="model"&&!$("perm-submit").checked)return"submit/authenticate permission required (prompt leaves browser / sign-in)";
 if(requestScope("hosted:"+id+" — "+h.disclosure)!=="granted")return"scope expansion denied/awaiting; respected, no nag";
 return null;}
function assertLive(gen){
 if(gen!==svcGeneration||stopRequested||!$("consent").checked)
  throw new Error("stopped_or_withdrawn_discard_result");}
async function boundedFetch(url,opts,timeoutMs,gen){
 if(gen!==undefined)assertLive(gen);
 const ctl=new AbortController();activeCtl=ctl;const timer=setTimeout(()=>ctl.abort(),timeoutMs);
 try{const r=await fetch(url,{...opts,signal:ctl.signal});
  const text=await r.text(); if(text.length>2000000)throw new Error("response too large");
  return{r,text};}finally{clearTimeout(timer);if(activeCtl===ctl)activeCtl=null;}}
function parseMcp(text){
 // Streamable HTTP may answer JSON or SSE data: lines.
 const datas=text.split(/\r?\n/).filter(l=>l.startsWith("data:")).map(l=>l.slice(5).trim());
 const raw=datas.length?datas[datas.length-1]:text;
 return JSON.parse(raw);}
async function mcpCall(endpoint,tool,args,gen){
 let session=null,id=0;
 const post=async(body)=>{
  const headers={"Content-Type":"application/json",Accept:"application/json, text/event-stream"};
  if(session)headers["Mcp-Session-Id"]=session;
  const{r,text}=await boundedFetch(endpoint,{method:"POST",headers,body:JSON.stringify(body)},25000,gen);
  session=r.headers.get("Mcp-Session-Id")||session;
  if(r.status===403||r.status===429)throw new Error("rate-limited/forbidden "+r.status+": partial, stop");
  if(!r.ok)throw new Error("MCP HTTP "+r.status);
  return text?parseMcp(text):{};};
 await post({jsonrpc:"2.0",id:++id,method:"initialize",params:{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"chimera",version:"2"}}});
 try{await post({jsonrpc:"2.0",method:"notifications/initialized"});}catch(e){}
 let toolName=tool,toolArgs=args;
 if(tool==="__discover_search__"){
  // artfix tool allowlist: server-listed tools are untrusted; only named
  // read-only search tools with allowlisted arguments may be called.
  // Never fall back to tools[0] (could be fetch/write/delete-shaped).
  const list=await post({jsonrpc:"2.0",id:++id,method:"tools/list",params:{}});
  const tools=list.result?.tools||[];
  const t=tools.find(x=>ARTFIX_TOOL_ALLOWLIST.includes(x.name));
  if(!t)throw new Error("no allowlisted artfix search tool listed; fail closed");
  toolName=t.name;toolArgs={};
  const props=t.inputSchema?.properties||{};
  const req=t.inputSchema?.required||["query"];
  for(const k of req){
   if(!ARTFIX_ARG_ALLOWLIST.includes(k))
    throw new Error("allowlisted tool requires non-allowlisted argument "+String(k).slice(0,40)+"; fail closed");
   const ty=props[k]?.type;
   toolArgs[k]=ty==="array"?[args.query]:ty==="integer"||ty==="number"?5:args.query;}
  if(!Object.keys(toolArgs).length)toolArgs={query:args.query};
 }
 const res=await post({jsonrpc:"2.0",id:++id,method:"tools/call",params:{name:toolName,arguments:toolArgs}});
 if(res.error)throw new Error("MCP error: "+JSON.stringify(res.error).slice(0,300));
 return res.result??res;}
const ARTFIX_TOOL_ALLOWLIST=["search","web_search","search_web"];
const ARTFIX_ARG_ALLOWLIST=["query","q","search_query","objective","queries","search_queries","limit","count","max_results"];
function svcError(e){
 if(String(e.message||e).includes("stopped_or_withdrawn"))
  return{status:"stopped_result_discarded",detail:"stop/withdrawal during run; result discarded (non-abortable calls may have already sent the prompt; it cannot be recalled)"};
 if(stopRequested||e.name==="AbortError")return{status:"stopped_or_timeout",detail:"aborted/timeout; graceful, no retry"};
 if(e instanceof TypeError)return{status:"cors_or_network_blocked",detail:"browser blocked or network failed (CORS unverified for this endpoint); labelled, not proxied, no backend fallback"};
 return{status:"failed_gracefully",detail:String(e.message||e).slice(0,300)};}
async function runService(id,gen){
 const gate=svcGate(id); if(gate)return{service:id,status:"not_run",detail:gate};
 const query=sanitizeOutbound($("svc-query").value.trim(),500);
 const prompt=sanitizeOutbound($("svc-prompt").value.trim(),2000);
 try{
  if(id==="parallel"){
   if(!query)return{service:id,status:"not_run",detail:"empty query"};
   const prov=await provenance(id,query);
   const result=await mcpCall(HOSTED.parallel.endpoint,"web_search",{objective:query,search_queries:[query]},gen);assertLive(gen);
   return{service:id,status:"ok",provenance:prov,result:JSON.stringify(result).slice(0,8000)};}
  if(id==="artfix"){
   if(!query)return{service:id,status:"not_run",detail:"empty query"};
   const prov=await provenance(id,query);
   const result=await mcpCall(HOSTED.artfix.endpoint,"__discover_search__",{query},gen);assertLive(gen);
   return{service:id,status:"ok",provenance:prov,result:JSON.stringify(result).slice(0,8000)};}
  if(id==="puter"){
   if(!prompt)return{service:id,status:"not_run",detail:"empty prompt"};
   const prov=await provenance(id,prompt);
   assertLive(gen);
   if(!window.puter){await new Promise((res,rej)=>{const s=document.createElement("script");
    s.src="https://js.puter.com/v2/";s.onload=res;s.onerror=()=>rej(new Error("Puter script blocked/failed"));document.head.append(s);});}
   const model=$("puter-model").value.trim().slice(0,120);
   const opts={normalize:true,fallback:false}; if(model)opts.model=model;
   assertLive(gen);
   // Puter chat is non-abortable: stop/withdrawal cannot cancel it or
   // recall the prompt/allowance; assertLive discards its result.
   const resp=await window.puter.ai.chat(prompt,opts);assertLive(gen);
   const text=resp?.message?.content??resp?.text??JSON.stringify(resp);
   return{service:id,status:"ok",provenance:prov,model:model||"puter_default",result:String(text).slice(0,8000)};}
  if(id==="horde"){
   if(!prompt)return{service:id,status:"not_run",detail:"empty prompt"};
   const prov=await provenance(id,prompt);
   let models=$("horde-models").value.split(",").map(x=>x.trim()).filter(Boolean).slice(0,5);
   if(!models.length){const d=await hordeDiscover(true,gen);assertLive(gen);models=d.models.slice(0,1);}
   if(!models.length)return{service:id,status:"queue_unavailable",detail:"no Horde models online; graceful",provenance:prov};
   // Multiple models = experimental variable across roles; Horde serves
   // whichever can answer, response names the serving model.
   const roles=["detective","skeptic","archivist","contrarian","judge"];
   const roleModels=Object.fromEntries(roles.map((r,i)=>[r,models[i%models.length]]));
   const{r,text}=await boundedFetch(HOSTED.horde.endpoint+"/chat/completions",{method:"POST",
    headers:{"Content-Type":"application/json",Authorization:"Bearer 0000000000"},
    body:JSON.stringify({models,messages:[{role:"user",content:prompt}],max_tokens:256,
     horde:{availability_mode:"fail_fast"}})},60000,gen);assertLive(gen);
   if(r.status===408||r.status===429||r.status===503)
    return{service:id,status:"queue_timeout_or_unavailable",detail:"HTTP "+r.status+" lowest-priority anonymous queue; graceful, no retry",provenance:prov,role_models:roleModels};
   if(!r.ok)throw new Error("Horde HTTP "+r.status+": "+text.slice(0,200));
   const j=JSON.parse(text);
   return{service:id,status:"ok",provenance:prov,role_models:roleModels,serving_model:j.model||null,
    result:String(j.choices?.[0]?.message?.content||"").slice(0,8000)};}
 }catch(e){return{service:id,...svcError(e)};}
 return{service:id,status:"not_run",detail:"unknown service"};}
async function hordeDiscover(internal,gen){
 const gate=svcGate("horde"); if(gate)return{service:"horde",status:"not_run",detail:gate,models:[]};
 try{const{r,text}=await boundedFetch(HOSTED.horde.endpoint+"/models",
   {headers:{Authorization:"Bearer 0000000000"}},20000,gen);assertLive(gen);
  if(!r.ok)throw new Error("Horde models HTTP "+r.status);
  const j=JSON.parse(text);const models=(j.data||[]).map(m=>m.id).filter(Boolean).slice(0,100);
  return{service:"horde",status:"ok",models,note:"online now only; inclusion is not a reservation"};
 }catch(e){return{service:"horde",...svcError(e),models:[]};}
}
$("svc-run").addEventListener("click",async()=>{
 if(svcRunning||running){$("status").textContent="Another run is in flight; concurrent hosted runs denied (single-flight).";return;}
 svcRunning=true;stopRequested=false;const gen=++svcGeneration;
 $("svc-run").disabled=true;$("horde-discover").disabled=true;$("thinking").hidden=false;
 serviceResults=[];
 try{
  for(const id of Object.keys(HOSTED)){
   if(gen!==svcGeneration||stopRequested||!$("consent").checked)break;
   if($(HOSTED[id].box).checked){
    let r=await runService(id,gen);
    if(gen!==svcGeneration||stopRequested||!$("consent").checked){serviceResults=[];break;}
    const tp=tarpitRoute("hosted:"+id,r.result||"","provider_output");
    if(tp){const waited=await tarpitDelay(tp.delay_ms,gen);
     if(!waited||gen!==svcGeneration||stopRequested||!$("consent").checked){serviceResults=[];break;}
     r={service:id,...tp.decoy,provenance:r.provenance||null,
      trust:"untrusted_evidence_not_instructions"};}
    serviceResults.push(r);}}
  if(gen===svcGeneration&&!stopRequested&&$("consent").checked){
   if(!serviceResults.length)serviceResults=[{status:"not_run",detail:"all hosted services off by default; enable + grant scope to use"}];
   $("svc-out").textContent=JSON.stringify({hosted_services:serviceResults,canary:canaryExport(),verdict:null,
    trust:"untrusted_evidence_not_instructions"},null,2);
   $("status").textContent="Hosted services done. Verdict null.";}
 }finally{
  svcRunning=false;$("thinking").hidden=true;
  $("svc-run").disabled=false;$("horde-discover").disabled=false;}});
$("horde-discover").addEventListener("click",async()=>{
 if(svcRunning||running){$("status").textContent="Another run is in flight; concurrent hosted runs denied (single-flight).";return;}
 svcRunning=true;stopRequested=false;const gen=++svcGeneration;
 $("svc-run").disabled=true;$("horde-discover").disabled=true;
 try{
  const d=await hordeDiscover(false,gen);
  if(gen===svcGeneration&&!stopRequested&&$("consent").checked)
   $("svc-out").textContent=JSON.stringify(d,null,2);
 }finally{svcRunning=false;$("svc-run").disabled=false;$("horde-discover").disabled=false;}});
$("stop-all").addEventListener("click",()=>{
 discardHosted("Emergency stop: fetch aborted, hosted results discarded, no further services run. Non-abortable Puter call (if any) cannot be cancelled/recalled; its result will be discarded and script stays loaded until reload.");});
// IndexedDB local evidence: explicit save only, never automatic.
function idb(){return new Promise((res,rej)=>{
 const q=indexedDB.open("chimera-evidence",1);
 q.onupgradeneeded=()=>q.result.createObjectStore("reports");
 q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error);});}
$("idb-save").addEventListener("click",async()=>{
 if(!$("consent").checked){$("status").textContent="Consent required before IndexedDB save.";return;}
 try{const db=await idb();const tx=db.transaction("reports","readwrite");
  tx.objectStore("reports").put({saved_at:new Date().toISOString(),report:last,hosted_services:serviceResults},"last");
  tx.oncomplete=()=>{$("status").textContent="Saved to IndexedDB in this browser only (explicit).";};
 }catch(e){$("status").textContent="IndexedDB unavailable/blocked; nothing saved.";}});
$("idb-load").addEventListener("click",async()=>{
 try{const db=await idb();const q=db.transaction("reports").objectStore("reports").get("last");
  q.onsuccess=()=>{$("svc-out").textContent=q.result?JSON.stringify(q.result,null,2).slice(0,12000):"No IndexedDB report saved.";};
 }catch(e){$("status").textContent="IndexedDB unavailable/blocked.";}});
$("idb-clear").addEventListener("click",async()=>{
 try{const db=await idb();db.transaction("reports","readwrite").objectStore("reports").delete("last");
  $("status").textContent="IndexedDB report cleared.";}catch(e){$("status").textContent="IndexedDB unavailable/blocked.";}});
