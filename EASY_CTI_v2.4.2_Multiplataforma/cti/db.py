from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 created_at TEXT NOT NULL,
 indicator TEXT NOT NULL,
 indicator_type TEXT NOT NULL,
 score INTEGER NOT NULL,
 verdict TEXT NOT NULL,
 summary TEXT NOT NULL,
 evidence_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 created_at TEXT NOT NULL,
 investigation_id INTEGER,
 role TEXT NOT NULL,
 content TEXT NOT NULL,
 FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db(path: Path | None = None) -> Path:
    db_path = path or settings().db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA)
    return db_path


_UNWIRED: set[str] = set()


def _storage_hook(db_path: Path, conn: sqlite3.Connection):
    """v2.4.0: com CTI_STORAGE_BACKEND=elasticsearch|opensearch, liga o outbox (gatilhos + envio após o commit).
    No SQLite, remove gatilhos de sincronização deixados por um uso anterior do cluster (uma vez por processo)."""
    import os
    name = os.getenv("CTI_STORAGE_BACKEND", "sqlite").strip().lower() or "sqlite"
    if name in ("elasticsearch", "opensearch"):
        _UNWIRED.discard(str(db_path))
        from .storage.elasticsearch import SyncHook
        return SyncHook(name)
    if str(db_path) not in _UNWIRED:
        _UNWIRED.add(str(db_path))
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name LIKE 'cti_sync_%' LIMIT 1").fetchone():
            from .storage.elasticsearch import unwire
            unwire(conn)
            conn.commit()
    return None


@contextmanager
def connection(path: Path | None = None):
    db_path = init_db(path)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        hook = _storage_hook(db_path, conn)
        before = hook.before(conn) if hook else None
        yield conn
        conn.commit()
        if hook:
            hook.after(conn, before)
    finally:
        conn.close()


def save_investigation(indicator: str, indicator_type: str, score: int, verdict: str, summary: str, evidence: dict[str, Any], path: Path | None = None) -> int:
    with connection(path) as conn:
        cur = conn.execute(
            "INSERT INTO investigations(created_at,indicator,indicator_type,score,verdict,summary,evidence_json) VALUES (?,?,?,?,?,?,?)",
            (utcnow(), indicator, indicator_type, score, verdict, summary, json.dumps(evidence, ensure_ascii=False)),
        )
        return int(cur.lastrowid)


def get_investigation(investigation_id: int, path: Path | None = None) -> dict[str, Any] | None:
    with connection(path) as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if not row:
        return None
    data = dict(row)
    data["evidence"] = json.loads(data.pop("evidence_json"))
    return data


def list_investigations(limit: int = 100, path: Path | None = None) -> list[dict[str, Any]]:
    limit = max(1, min(500, int(limit)))
    with connection(path) as conn:
        rows = conn.execute("SELECT id,created_at,indicator,indicator_type,score,verdict,summary FROM investigations ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def save_agent_message(role: str, content: str, investigation_id: int | None = None, path: Path | None = None) -> int:
    if role not in {"user", "assistant", "system"}:
        raise ValueError("Papel inválido")
    with connection(path) as conn:
        cur = conn.execute(
            "INSERT INTO agent_messages(created_at,investigation_id,role,content) VALUES (?,?,?,?)",
            (utcnow(), investigation_id, role, content[:20000]),
        )
        return int(cur.lastrowid)


def stats(days: int = 30, path: Path | None = None) -> dict[str, Any]:
    """Indicadores agregados para o painel executivo (somente dados locais)."""
    days = max(1, min(365, int(days)))
    with connection(path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        by_verdict = {r[0]: r[1] for r in conn.execute("SELECT verdict, COUNT(*) FROM investigations GROUP BY verdict")}
        by_type = {r[0]: r[1] for r in conn.execute("SELECT indicator_type, COUNT(*) FROM investigations GROUP BY indicator_type")}
        timeline = [dict(r) for r in conn.execute(
            "SELECT substr(created_at,1,10) AS day, verdict, COUNT(*) AS count FROM investigations "
            "WHERE created_at >= strftime('%Y-%m-%dT%H:%M:%S','now', ?) GROUP BY day, verdict ORDER BY day", (f"-{days} days",))]
        last7 = conn.execute("SELECT COUNT(*) FROM investigations WHERE created_at >= strftime('%Y-%m-%dT%H:%M:%S','now','-7 days')").fetchone()[0]
        top = [dict(r) for r in conn.execute(
            "SELECT id, created_at, indicator, indicator_type, score, verdict FROM investigations "
            "ORDER BY score DESC, id DESC LIMIT 10")]
        agent_msgs = conn.execute("SELECT COUNT(*) FROM agent_messages WHERE role='user'").fetchone()[0]
    return {"total": total, "last_7_days": last7, "by_verdict": by_verdict, "by_type": by_type,
            "timeline": timeline, "top": top, "agent_questions": agent_msgs}
