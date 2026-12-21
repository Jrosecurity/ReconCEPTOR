
import os
import json
import time
import hashlib

CHECKPOINT_NAME = "checkpoint.json"

PHASES = [
    "passive", "api_sources", "favicon", "xtool", "historical",
    "js_analysis", "supplychain", "cachetest", "dnsintel", "analyze", "report",
]

def args_signature(domain, flags):
    blob = json.dumps({"domain": (domain or "").lower().strip(), "flags": flags},
                      sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()[:16]

class Checkpoint:

    def __init__(self, scan_dir, domain, args_sig, enabled=True):
        self.scan_dir = scan_dir
        self.path = os.path.join(scan_dir, CHECKPOINT_NAME) if scan_dir else None
        self.domain = domain
        self.args_sig = args_sig
        self.enabled = bool(enabled and scan_dir)
        self._done = set()
        self._data = {}

    def load(self):
        if not self.path:
            return self
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                self._data = json.load(f)
            if isinstance(self._data, dict):
                pd = self._data.get("phases_done", [])
                if isinstance(pd, list):
                    self._done = set(str(p) for p in pd)
            else:
                self._data = {}
        except Exception:
            self._data = {}
            self._done = set()
        return self

    def reset_fresh(self):
        self._done = set()
        self._data = {}
        return self

    def start(self):
        if self.enabled:
            self._write(complete=False)
        return self

    def sig_matches(self):
        return self._data.get("args_sig") == self.args_sig

    def stored_sig(self):
        return self._data.get("args_sig")

    def is_complete(self):
        return bool(self._data.get("complete"))

    def done_phases(self):
        return set(self._done)

    def is_done(self, phase):
        return self.enabled and phase in self._done

    def mark_done(self, phase, ds=None):
        if not self.enabled:
            return
        if ds is not None:
            try:
                ds.flush()
            except Exception:
                pass
        self._done.add(phase)
        self._write(complete=False)

    def mark_complete(self, ds=None):
        if not self.enabled:
            return
        if ds is not None:
            try:
                ds.flush()
            except Exception:
                pass
        self._write(complete=True)

    def _write(self, complete):
        if not self.enabled or not self.path:
            return
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        data = {
            "domain": self.domain,
            "args_sig": self.args_sig,
            "created": self._data.get("created", now),
            "updated": now,
            "phases_done": sorted(self._done),
            "complete": bool(complete),
        }
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            self._data = data
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass

def find_resumable(outputs_dir, domain, args_sig=None):
    if not outputs_dir or not os.path.isdir(outputs_dir):
        return None
    dom = (domain or "").lower().strip()
    cands = []
    try:
        entries = os.listdir(outputs_dir)
    except Exception:
        return None
    for name in entries:
        d = os.path.join(outputs_dir, name)
        cp = os.path.join(d, CHECKPOINT_NAME)
        if not os.path.isfile(cp):
            continue
        try:
            with open(cp, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                continue
            if (data.get("domain") or "").lower().strip() != dom:
                continue
            if data.get("complete"):
                continue
            if args_sig is not None and data.get("args_sig") != args_sig:
                continue

            if not os.path.isfile(os.path.join(d, "reconceptor.db")):
                continue
            mt = os.path.getmtime(cp)
            cands.append((mt, d))
        except Exception:
            continue
    if not cands:
        return None
    cands.sort(reverse=True)
    return cands[0][1]

def db_integrity_ok(db_path):
    if not db_path or not os.path.isfile(db_path):
        return False
    try:
        import sqlite3
        con = sqlite3.connect(db_path)
        try:
            row = con.execute("PRAGMA integrity_check").fetchone()
            return bool(row and str(row[0]).lower() == "ok")
        finally:
            con.close()
    except Exception:
        return False
