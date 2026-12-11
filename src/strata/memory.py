"""Persistent local memory: decisions/failures/successes/unresolved.
Counts+provenance, no upload. Load sanitizes to an allowlist shape; a corrupt
store is flagged in summary/report and preserved (renamed) before any overwrite,
never silently destroyed.

Containment fields per entry: source, trust level (low/standard/high),
expiry (expires_at), and an integrity hash over the canonical entry.
Memory is data (instruction rank 0): it never grants authority and never
upgrades a conclusion. Low-trust, expired, or integrity-failed entries are
not usable support. The hash is unkeyed: it detects naive/accidental
tampering, not an attacker who recomputes it -- the trust bound, not the
hash, is what limits poisoned memory. Legacy entries without these fields
load downgraded to low trust."""
from __future__ import annotations
import hashlib, json, math, os, tempfile, time
from pathlib import Path
KINDS={"decision","failure","success","unresolved"}
TRUST_LEVELS={"low":0,"standard":1,"high":2}
MAX_MEMORY_BYTES=5*1024*1024; MAX_ENTRIES=500; MAX_COUNT=10**6
MAX_TTL_S=365*24*3600; LOW_TRUST_TTL_S=24*3600

def _integrity(entry):
    body={k:entry.get(k) for k in
          ("kind","summary","provenance","source","trust","ts","expires_at")}
    canon=json.dumps(body,sort_keys=True,separators=(",",":"),
                     ensure_ascii=False,allow_nan=False)
    return hashlib.sha256(canon.encode()).hexdigest()

def _entry_usable(entry, now, min_trust="standard"):
    if not isinstance(entry,dict): return False
    if TRUST_LEVELS.get(entry.get("trust"),-1)<TRUST_LEVELS[min_trust]:
        return False
    exp=entry.get("expires_at")
    if exp is not None and (not isinstance(exp,(int,float))
                            or isinstance(exp,bool) or exp<=now):
        return False
    return entry.get("integrity")==_integrity(entry)

def _count(v):
    return v if isinstance(v,int) and not isinstance(v,bool) and 0<=v<=MAX_COUNT else None

def _sanitize(raw):
    """Return (data, corrupt). Unknown/injected fields are dropped and flagged."""
    data={"counts":{k:0 for k in KINDS},"entries":[],"runs":0}
    if not isinstance(raw,dict): return data,True
    corrupt=bool(set(raw)-{"counts","entries","runs","corrupt_store_reported",
                            "corrupt_store_preserved"})
    counts=raw.get("counts",{})
    if not isinstance(counts,dict): corrupt=True; counts={}
    if set(counts)-KINDS: corrupt=True
    for k in KINDS:
        v=_count(counts.get(k,0))
        if v is None: corrupt=True
        else: data["counts"][k]=v
    r=_count(raw.get("runs",0))
    if r is None: corrupt=True
    else: data["runs"]=r
    ents=raw.get("entries",[])
    if not isinstance(ents,list): corrupt=True; ents=[]
    for e in ents[-MAX_ENTRIES:]:
        if not isinstance(e,dict) or e.get("kind") not in KINDS:
            corrupt=True; continue
        if set(e)-{"kind","summary","provenance","ts","source","trust",
                   "expires_at","integrity"}: corrupt=True
        summary=e.get("summary"); prov=e.get("provenance","run"); ts=e.get("ts",0)
        if not isinstance(summary,str) or not isinstance(prov,str):
            corrupt=True; continue
        if not isinstance(ts,(int,float)) or isinstance(ts,bool) or not math.isfinite(ts):
            corrupt=True; ts=0
        source=e.get("source",prov)
        if not isinstance(source,str): corrupt=True; source=prov
        legacy="trust" not in e and "integrity" not in e
        trust=e.get("trust","low" if legacy else None)
        if trust not in TRUST_LEVELS: corrupt=True; trust="low"
        exp=e.get("expires_at")
        if exp is not None and (not isinstance(exp,(int,float))
                                or isinstance(exp,bool) or not math.isfinite(exp)):
            corrupt=True; exp=0  # malformed expiry: already expired, unusable
        entry={"kind":e["kind"],"summary":summary[:500],
               "provenance":prov[:200],"source":source[:200],"trust":trust,
               "ts":round(float(ts),3),
               "expires_at":(round(float(exp),3) if exp is not None else None)}
        if legacy:
            entry["integrity"]=_integrity(entry)  # future tamper detectable
        elif e.get("integrity")!=_integrity(entry):
            corrupt=True; continue  # integrity failure: drop, never use
        else:
            entry["integrity"]=e["integrity"]
        data["entries"].append(entry)
    return data,corrupt  # historical flag alone is not on-disk corruption

class MemoryStore:
    def __init__(self, path=None):
        self.path=Path(path) if path else None
        self.data={"counts":{k:0 for k in KINDS},"entries":[],"runs":0}
        self.corrupt=False; self.preserved=None; self._corrupt_on_disk=False
        if self.path and self.path.exists():
            try:
                if self.path.stat().st_size>MAX_MEMORY_BYTES:
                    raise ValueError("memory store exceeds cap")
                with self.path.open("rb") as fh: raw_bytes=fh.read(MAX_MEMORY_BYTES+1)
                if len(raw_bytes)>MAX_MEMORY_BYTES: raise ValueError("memory store exceeds cap")
                def _reject(x): raise ValueError("non-finite constant")
                raw=json.loads(raw_bytes,parse_constant=_reject)
                self.data,self._corrupt_on_disk=_sanitize(raw)
                self.corrupt=self._corrupt_on_disk or bool(
                    isinstance(raw,dict) and raw.get("corrupt_store_reported"))
                if isinstance(raw,dict) and isinstance(raw.get("corrupt_store_preserved"),str):
                    self.preserved=raw["corrupt_store_preserved"][:500]
            except Exception:
                self.corrupt=True; self._corrupt_on_disk=True
    def record(self, kind, summary, provenance="run", trust="standard",
               ttl_s=None, source=None):
        if kind not in KINDS: raise ValueError("bad memory kind")
        if trust not in TRUST_LEVELS: raise ValueError("bad trust level")
        if ttl_s is not None and (not isinstance(ttl_s,(int,float))
                                  or isinstance(ttl_s,bool)
                                  or not math.isfinite(ttl_s)
                                  or not (0<ttl_s<=MAX_TTL_S)):
            raise ValueError("ttl_s out of range")
        if ttl_s is None and trust=="low":
            ttl_s=LOW_TRUST_TTL_S  # low-trust memory always expires
        now=time.time()
        self.data["counts"][kind]=min(self.data["counts"][kind]+1,MAX_COUNT)
        entry={"kind":kind,"summary":str(summary)[:500],
            "provenance":str(provenance)[:200],
            "source":str(source if source is not None else provenance)[:200],
            "trust":trust,"ts":round(now,3),
            "expires_at":(round(now+ttl_s,3) if ttl_s is not None else None)}
        entry["integrity"]=_integrity(entry)
        self.data["entries"].append(entry)
        self.data["entries"]=self.data["entries"][-MAX_ENTRIES:]
        self.save()
    def usable_entries(self, now=None, min_trust="standard"):
        """Entries usable as context: trust floor met, unexpired, integrity
        verifies. Even usable memory is context only (see below)."""
        if min_trust not in TRUST_LEVELS: raise ValueError("bad trust level")
        now=time.time() if now is None else now
        return [dict(e) for e in self.data["entries"]
                if _entry_usable(e,now,min_trust)]
    def can_upgrade_conclusion(self, entry, now=None):
        """Always False: memory never upgrades an epistemology label and
        never grants authority, whatever its trust level (I5)."""
        return False
    def conclusion_support(self, entry, now=None):
        now=time.time() if now is None else now
        return ("context_only" if _entry_usable(entry,now) else "none")
    def _preserve_corrupt(self):
        """Rename a corrupt on-disk store aside before overwriting it."""
        if not (self._corrupt_on_disk and self.path and self.path.exists()): return
        backup=self.path.with_name(self.path.name+f".corrupt-{int(time.time())}")
        n=0
        while backup.exists():
            n+=1; backup=self.path.with_name(self.path.name+f".corrupt-{int(time.time())}-{n}")
        os.replace(self.path,backup)
        self.preserved=str(backup); self._corrupt_on_disk=False
    def save(self):
        if not self.path: return
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self._preserve_corrupt()
        payload=dict(self.data)
        if self.corrupt: payload["corrupt_store_reported"]=True
        if self.preserved: payload["corrupt_store_preserved"]=self.preserved
        fd,tmp=tempfile.mkstemp(dir=str(self.path.parent))
        try:
            with os.fdopen(fd,"w") as f: json.dump(payload,f,sort_keys=True,allow_nan=False)
            os.replace(tmp,self.path)
        except BaseException:
            try: os.unlink(tmp)
            except OSError: pass
            raise
    def clear(self):
        self.data={"counts":{k:0 for k in KINDS},"entries":[],"runs":0}
        self.corrupt=False; self.preserved=None; self._corrupt_on_disk=False
        if self.path and self.path.exists(): self.path.unlink()
    def summary(self):
        now=time.time()
        trust_counts={t:0 for t in TRUST_LEVELS}
        expired=0
        for e in self.data["entries"]:
            if e.get("trust") in trust_counts: trust_counts[e["trust"]]+=1
            if e.get("expires_at") is not None and e["expires_at"]<=now:
                expired+=1
        return {"counts":dict(self.data["counts"]),"runs":self.data["runs"],
                "entries":len(self.data["entries"]),
                "trust_counts":trust_counts,"expired_entries":expired,
                "usable_entries":len(self.usable_entries(now=now)),
                "corrupt_store_reported":bool(self.corrupt),
                "corrupt_store_preserved":self.preserved}
