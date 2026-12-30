
import os
import json
import time
import atexit
import sqlite3
import tempfile
import threading
from core.normalizer import normalize, NormalizeError, safe_urlparse

_TYPES = ("subdomain", "url", "port", "ip", "technology",
          "secret", "parameter", "email", "meta")

class DataStore:
    _instance = None
    _init_lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        with cls._init_lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
        return cls._instance

    def __init__(self, db_path: str = None):
        if self._initialized:
            return
        self._lock = threading.RLock()
        self._db_path = db_path or os.path.join(
            tempfile.gettempdir(), f"reconceptor_{os.getpid()}.db")
        self._conn = None
        self._writes_since_commit = 0
        self._dirty_log = []
        self._stats = {k: {"added": 0, "duplicate": 0, "dirty": 0} for k in _TYPES}
        self._scope_spec = None
        self._scope_apex = None
        self._scope_skipped = 0
        self._connect()
        self._create_schema()
        atexit.register(self._cleanup)
        self._initialized = True

    def _cleanup(self):
        try:
            self._conn.commit()
        except Exception:
            pass
        try:
            self._conn.close()
        except Exception:
            pass

        in_tmp = os.path.dirname(os.path.abspath(self._db_path)) == os.path.abspath(tempfile.gettempdir())
        if in_tmp:
            for suf in ("", "-wal", "-shm"):
                try:
                    os.remove(self._db_path + suf)
                except OSError:
                    pass

    def _connect(self):

        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)

        for suf in ("", "-wal", "-shm"):
            try:
                os.chmod(self._db_path + suf, 0o600)
            except OSError:
                pass
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA temp_store=MEMORY")
        for suf in ("-wal", "-shm"):
            try:
                os.chmod(self._db_path + suf, 0o600)
            except OSError:
                pass

    def _create_schema(self):
        with self._lock:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS items (
                    type         TEXT NOT NULL,
                    value        TEXT NOT NULL,
                    sources      TEXT,
                    raw_samples  TEXT,
                    source_count INTEGER,
                    confidence   TEXT,
                    first_seen   TEXT,
                    last_seen    TEXT,
                    PRIMARY KEY (type, value)
                ) WITHOUT ROWID
            """)
            self._conn.commit()

    def reset(self):
        with self._lock:
            self._conn.execute("DELETE FROM items")
            self._conn.commit()
            self._dirty_log = []
            self._writes_since_commit = 0
            self._scope_skipped = 0
            self._stats = {k: {"added": 0, "duplicate": 0, "dirty": 0} for k in _TYPES}

    def _maybe_commit(self, force=False):
        self._writes_since_commit += 1
        if force or self._writes_since_commit >= 4000:
            self._conn.commit()
            self._writes_since_commit = 0

    def flush(self):
        with self._lock:
            try:
                self._conn.commit()
                self._writes_since_commit = 0
                self._conn.execute("PRAGMA wal_checkpoint(FULL)")
            except Exception:
                pass

    def set_scope(self, spec, apex):
        self._scope_spec = spec
        self._scope_apex = (apex or "").lower().strip()

    def _host_in_scope(self, host):
        host = (host or "").lower().strip().rstrip(".")
        if not host:
            return False

        if self._scope_spec is None:
            return True
        if isinstance(self._scope_spec, list) and not self._scope_spec:
            return False
        if self._scope_spec == "apex":
            return host == self._scope_apex or host == "www." + self._scope_apex

        import fnmatch
        for pat in self._scope_spec:
            pat = pat.strip().lower()
            if not pat:
                continue

            if pat == "apex":
                if host == self._scope_apex or host == "www." + self._scope_apex:
                    return True
                continue

            if pat.startswith("*.") and pat.count("*") == 1:
                base = pat[2:]
                if host == base or host.endswith("." + base):
                    return True
                continue

            if "*" not in pat and "?" not in pat:
                if host == pat:
                    return True
                continue

            last_seg = pat.rsplit(".", 1)[-1]
            if "*" in last_seg or "?" in last_seg:

                continue
            if fnmatch.fnmatchcase(host, pat):
                return True
        return False

    def _in_scope(self, data_type, normalized):

        if self._scope_spec is None:
            return True
        if isinstance(self._scope_spec, list) and not self._scope_spec:

            pass
        if data_type == "subdomain":
            return self._host_in_scope(normalized)
        if data_type == "url":
            try:

                host = (safe_urlparse(normalized).hostname or "")
                return self._host_in_scope(host)
            except Exception:

                return False
        return True

    def add(self, data_type: str, raw_value: str, source: str) -> bool:
        if data_type not in _TYPES:
            self._log_dirty(data_type, raw_value, source, "Bilinmeyen veri tipi")
            return None
        try:
            normalized = normalize(data_type, raw_value)
        except NormalizeError as e:
            self._log_dirty(data_type, raw_value, source, str(e))
            return None

        if not self._in_scope(data_type, normalized):
            with self._lock:
                self._scope_skipped += 1
            return None
        with self._lock:
            cur = self._conn.execute(
                "SELECT sources, raw_samples, source_count FROM items WHERE type=? AND value=?",
                (data_type, normalized))
            row = cur.fetchone()
            now = _now()
            if row is None:
                raw_samples = [raw_value] if raw_value != normalized else []
                self._conn.execute(
                    "INSERT INTO items VALUES (?,?,?,?,?,?,?,?)",
                    (data_type, normalized, json.dumps([source]),
                     json.dumps(raw_samples), 1, "low", now, now))
                self._stats[data_type]["added"] += 1
                self._maybe_commit()
                return True
            else:
                sources = json.loads(row[0] or "[]")
                raw_samples = json.loads(row[1] or "[]")
                sc = row[2] or 1
                changed = False
                if source not in sources:
                    sources.append(source); sc += 1; changed = True
                if raw_value != normalized and raw_value not in raw_samples and len(raw_samples) < 3:
                    raw_samples.append(raw_value); changed = True
                self._conn.execute(
                    "UPDATE items SET sources=?, raw_samples=?, source_count=?, "
                    "confidence=?, last_seen=? WHERE type=? AND value=?",
                    (json.dumps(sources), json.dumps(raw_samples), sc,
                     _confidence(sc), now, data_type, normalized))
                self._stats[data_type]["duplicate"] += 1
                if changed:
                    self._maybe_commit()
                return False

    def add_many(self, data_type: str, values: list, source: str):
        for v in values:
            self.add(data_type, v, source)

    def discard(self, data_type: str, values):
        """Removes results that a repeated check (--resume) has refuted or replaced."""
        with self._lock:
            self._conn.executemany("DELETE FROM items WHERE type=? AND value=?", [(data_type, v) for v in values])
            self._conn.commit()

    def _row_to_dict(self, r):
        return {"value": r[1], "sources": json.loads(r[2] or "[]"),
                "raw_samples": json.loads(r[3] or "[]"), "source_count": r[4],
                "confidence": r[5], "first_seen": r[6], "last_seen": r[7]}

    def get_all(self, data_type: str) -> list:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM items WHERE type=?", (data_type,))
            return [self._row_to_dict(r) for r in cur.fetchall()]

    def get_by_confidence(self, data_type: str, min_confidence: str) -> list:
        levels = {"low": 1, "medium": 2, "high": 3}
        ml = levels.get(min_confidence, 1)
        with self._lock:
            cur = self._conn.execute("SELECT * FROM items WHERE type=?", (data_type,))
            return [self._row_to_dict(r) for r in cur.fetchall()
                    if levels.get(r[5], 1) >= ml]

    def get_values(self, data_type: str) -> list:
        with self._lock:
            cur = self._conn.execute("SELECT value FROM items WHERE type=?", (data_type,))
            return [r[0] for r in cur.fetchall()]

    def iter_values(self, data_type: str):
        with self._lock:
            rows = self._conn.execute("SELECT value FROM items WHERE type=?", (data_type,)).fetchall()
        for r in rows:          # the lock is free while the caller works on a value
            yield r[0]

    def count(self, data_type: str) -> int:
        with self._lock:
            cur = self._conn.execute("SELECT COUNT(*) FROM items WHERE type=?", (data_type,))
            return cur.fetchone()[0]

    def get_stats(self) -> dict:
        with self._lock:
            return {k: dict(v) for k, v in self._stats.items()}

    def get_dirty_log(self) -> list:
        with self._lock:
            return list(self._dirty_log)

    def summary(self) -> dict:
        with self._lock:
            self._conn.commit()
            cur = self._conn.execute("SELECT type, COUNT(*) FROM items GROUP BY type")
            counts = dict(cur.fetchall())
            return {k: counts.get(k, 0) for k in _TYPES}

    def _log_dirty(self, data_type: str, value: str, source: str, reason: str):
        with self._lock:
            if len(self._dirty_log) < 2000:

                _v = ("" if value is None else str(value))[:200]
                self._dirty_log.append({"type": data_type, "value": _v,
                                        "source": source, "reason": reason, "time": _now()})
            if data_type in self._stats:
                self._stats[data_type]["dirty"] += 1

def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")

def _confidence(source_count: int) -> str:
    if source_count >= 3:
        return "high"
    elif source_count == 2:
        return "medium"
    return "low"
