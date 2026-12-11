"""Persistent local memory: decisions/failures/successes/unresolved.
Counts+provenance, no upload. Load sanitizes to an allowlist shape; a corrupt
store is flagged in summary/report and preserved (renamed) before any overwrite,
never silently destroyed."""
from __future__ import annotations
import json, math, os, tempfile, time
from pathlib import Path
KINDS={"decision","failure","success","unresolved"}
MAX_MEMORY_BYTES=5*1024*1024; MAX_ENTRIES=500; MAX_COUNT=10**6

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
        if set(e)-{"kind","summary","provenance","ts"}: corrupt=True
        summary=e.get("summary"); prov=e.get("provenance","run"); ts=e.get("ts",0)
        if not isinstance(summary,str) or not isinstance(prov,str):
            corrupt=True; continue
        if not isinstance(ts,(int,float)) or isinstance(ts,bool) or not math.isfinite(ts):
            corrupt=True; ts=0
        data["entries"].append({"kind":e["kind"],"summary":summary[:500],
                                "provenance":prov[:200],"ts":round(float(ts),3)})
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
    def record(self, kind, summary, provenance="run"):
        if kind not in KINDS: raise ValueError("bad memory kind")
        self.data["counts"][kind]=min(self.data["counts"][kind]+1,MAX_COUNT)
        self.data["entries"].append({"kind":kind,"summary":str(summary)[:500],
            "provenance":str(provenance)[:200],"ts":round(time.time(),3)})
        self.data["entries"]=self.data["entries"][-MAX_ENTRIES:]
        self.save()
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
        return {"counts":dict(self.data["counts"]),"runs":self.data["runs"],
                "entries":len(self.data["entries"]),
                "corrupt_store_reported":bool(self.corrupt),
                "corrupt_store_preserved":self.preserved}
