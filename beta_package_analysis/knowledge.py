"""Offline artifact knowledge base.

Read-only operations are the default.  Writes require an explicit ``learn`` or
``upsert`` call and normalize all values before persistence.
"""
from __future__ import annotations
import json, re, sqlite3
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import quote

_SCHEMA = Path(__file__).with_name("kb_schema.sql").read_text(encoding="utf-8")
_MAX = 512

def _clean(value: Any, *, max_len: int = _MAX) -> str:
    if value is None: return ""
    s = str(value).replace("\x00", "").strip()
    s = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", "", s)
    return s[:max_len]

def _json(value: Any) -> str:
    if not isinstance(value, Mapping): value = {}
    encoded = json.dumps(dict(value), ensure_ascii=False, sort_keys=True, allow_nan=False)
    return encoded if len(encoded) <= 4096 else "{}"

def _confidence(value: Any) -> float:
    try: n = float(value)
    except (TypeError, ValueError): n = 1.0
    return max(0.0, min(1.0, n))

class KnowledgeBase:
    def __init__(self, db_path=None, *, read_only=True):
        self.read_only = bool(read_only)
        self._memory = db_path is None
        if self._memory:
            self._db = sqlite3.connect(":memory:")
        else:
            path = Path(db_path).expanduser().absolute()
            if self.read_only:
                self._db = sqlite3.connect(f"file:{quote(str(path), safe='/')}?mode=ro", uri=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                self._db = sqlite3.connect(path)
        self._db.row_factory = sqlite3.Row
        if not self.read_only or self._memory:
            self._db.executescript(_SCHEMA)

    def close(self): self._db.close()
    def __enter__(self): return self
    def __exit__(self, *exc): self.close()

    def lookup_signatures(self, *, kind=None, pattern=None, value=None, name=None, limit=100):
        """Read matching signatures without modifying the database."""
        clauses, args = [], []
        for col, val in (("kind", kind), ("pattern", pattern), ("value", value), ("name", name)):
            if val is not None:
                clauses.append(f"{col} = ?"); args.append(_clean(val))
        try: lim = max(1, min(1000, int(limit)))
        except (TypeError, ValueError): lim = 100
        sql = "SELECT id,name,kind,pattern,value,source,confidence,metadata_json FROM signatures"
        if clauses: sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY confidence DESC, id LIMIT ?"; args.append(lim)
        return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def emit_facts(self, artifact_key=None, *, facts=None, analysis=None):
        """Return normalized facts; this is read-only and never persists input."""
        an = analysis if isinstance(analysis, Mapping) else {}
        key = _clean(artifact_key or an.get("artifact_key"))
        source = facts if facts is not None else an.get("facts", {})
        out = []
        if isinstance(source, Mapping): items = source.items()
        elif isinstance(source, Iterable) and not isinstance(source, (str, bytes)): items = ((str(i), v) for i, v in enumerate(source))
        else: items = ()
        for k, v in items:
            if isinstance(v, (dict, list)): v = json.dumps(v, ensure_ascii=False, sort_keys=True)
            k, v = _clean(k), _clean(v)
            if k and v: out.append({"artifact_key": key, "fact_key": k, "fact_value": v, "source": "analysis", "confidence": 1.0, "metadata_json": "{}"})
        return out

    def _write_guard(self):
        if self.read_only: raise PermissionError("knowledge base is read-only; use read_only=False")

    def upsert(self, *, signatures=(), facts=()):
        self._write_guard(); count = 0
        with self._db:
            for item in signatures:
                d = dict(item); name, kind, pattern, value = (_clean(d.get(k)) for k in ("name", "kind", "pattern", "value"))
                if not (name and pattern): continue
                self._db.execute("""INSERT INTO signatures(name,kind,pattern,value,source,confidence,metadata_json)
                    VALUES(?,?,?,?,?,?,?) ON CONFLICT(name,kind,pattern,value) DO UPDATE SET source=excluded.source,confidence=excluded.confidence,metadata_json=excluded.metadata_json,updated_at=CURRENT_TIMESTAMP""", (name, kind or "generic", pattern, value, _clean(d.get("source")) or "local", _confidence(d.get("confidence")), _json(d.get("metadata")))); count += 1
            for item in facts:
                d = dict(item); key, fk, fv = (_clean(d.get(k)) for k in ("artifact_key", "fact_key", "fact_value"))
                if not (key and fk and fv): continue
                self._db.execute("""INSERT INTO facts(artifact_key,fact_key,fact_value,source,confidence,metadata_json) VALUES(?,?,?,?,?,?)
                    ON CONFLICT(artifact_key,fact_key,fact_value) DO UPDATE SET source=excluded.source,confidence=excluded.confidence,metadata_json=excluded.metadata_json,updated_at=CURRENT_TIMESTAMP""", (key, fk, fv, _clean(d.get("source")) or "learned", _confidence(d.get("confidence")), _json(d.get("metadata")))); count += 1
        return count

    def learn(self, *, signatures=(), facts=()):
        return self.upsert(signatures=signatures, facts=facts)

def lookup_signatures(db_path=None, **filters):
    with KnowledgeBase(db_path, read_only=True) as kb: return kb.lookup_signatures(**filters)

def emit_facts(artifact_key=None, *, facts=None, analysis=None):
    with KnowledgeBase(None, read_only=True) as kb: return kb.emit_facts(artifact_key, facts=facts, analysis=analysis)
