"""SQLite persistence for tasks and live pipeline events."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Dict, List, Optional

_lock = threading.RLock()
_conn: Optional[sqlite3.Connection] = None
_path = ""

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    created_at REAL,
    updated_at REAL,
    status TEXT,
    stage TEXT,
    progress INTEGER,
    source TEXT,
    source_ref TEXT,
    sample_name TEXT,
    verdict TEXT,
    score INTEGER,
    error TEXT,
    result_json TEXT
);
CREATE TABLE IF NOT EXISTS events (
    task_id TEXT,
    seq INTEGER,
    ts REAL,
    stage TEXT,
    agent TEXT,
    level TEXT,
    message TEXT,
    data_json TEXT,
    PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id, seq);
"""


def init(data_dir: str) -> None:
    global _conn, _path
    os.makedirs(data_dir, exist_ok=True)
    _path = os.path.join(data_dir, "diting.db")
    _conn = sqlite3.connect(_path, check_same_thread=False)
    _conn.row_factory = sqlite3.Row
    with _lock:
        _conn.executescript(SCHEMA)
        _conn.commit()


def _c() -> sqlite3.Connection:
    if _conn is None:
        raise RuntimeError("db not initialised")
    return _conn


def create_task(source: str, source_ref: str, sample_name: str = "") -> str:
    task_id = uuid.uuid4().hex[:12]
    now = time.time()
    with _lock:
        _c().execute(
            "INSERT INTO tasks(id,created_at,updated_at,status,stage,progress,"
            "source,source_ref,sample_name,verdict,score,error,result_json) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (task_id, now, now, "queued", "ingest", 2, source, source_ref,
             sample_name, "", 0, "", ""))
        _c().commit()
    return task_id


def update_task(task_id: str, **fields) -> None:
    if not fields:
        return
    fields["updated_at"] = time.time()
    allowed = {"status", "stage", "progress", "sample_name", "verdict",
               "score", "error", "result_json", "source_ref"}
    cols = []
    vals = []
    for key, value in fields.items():
        if key not in allowed:
            continue
        cols.append("%s=?" % key)
        vals.append(value)
    if not cols:
        return
    vals.append(task_id)
    with _lock:
        _c().execute("UPDATE tasks SET %s WHERE id=?" % ",".join(cols), vals)
        _c().commit()


def get_task(task_id: str) -> Optional[Dict[str, object]]:
    with _lock:
        row = _c().execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not row:
        return None
    item = dict(row)
    try:
        item["result"] = json.loads(item.get("result_json") or "{}")
    except Exception:
        item["result"] = {}
    item.pop("result_json", None)
    return item


def list_tasks(limit: int = 50, offset: int = 0) -> List[Dict[str, object]]:
    with _lock:
        rows = _c().execute(
            "SELECT id,created_at,updated_at,status,stage,progress,source,"
            "sample_name,verdict,score,error FROM tasks "
            "ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset)).fetchall()
    return [dict(r) for r in rows]


def add_event(task_id: str, stage: str, agent: str, level: str,
              message: str, data: Optional[Dict[str, object]] = None) -> int:
    with _lock:
        row = _c().execute(
            "SELECT COALESCE(MAX(seq),0) AS s FROM events WHERE task_id=?",
            (task_id,)).fetchone()
        seq = int(row["s"]) + 1
        _c().execute(
            "INSERT INTO events(task_id,seq,ts,stage,agent,level,message,data_json)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (task_id, seq, time.time(), stage, agent, level, message,
             json.dumps(data or {}, ensure_ascii=False)))
        _c().commit()
    return seq


def get_events(task_id: str, after: int = 0, limit: int = 500) -> List[Dict[str, object]]:
    with _lock:
        rows = _c().execute(
            "SELECT * FROM events WHERE task_id=? AND seq>? ORDER BY seq LIMIT ?",
            (task_id, after, limit)).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        try:
            item["data"] = json.loads(item.get("data_json") or "{}")
        except Exception:
            item["data"] = {}
        item.pop("data_json", None)
        out.append(item)
    return out


def delete_task(task_id: str) -> bool:
    with _lock:
        cur = _c().execute("DELETE FROM tasks WHERE id=?", (task_id,))
        _c().execute("DELETE FROM events WHERE task_id=?", (task_id,))
        _c().commit()
    return cur.rowcount > 0


def stats() -> Dict[str, object]:
    with _lock:
        total = _c().execute("SELECT COUNT(*) AS n FROM tasks").fetchone()["n"]
        done = _c().execute(
            "SELECT COUNT(*) AS n FROM tasks WHERE status='done'").fetchone()["n"]
        avg = _c().execute(
            "SELECT AVG(score) AS s FROM tasks WHERE status='done'").fetchone()["s"]
    return {"tasks": total, "done": done,
            "avg_score": int(avg) if avg else 0}
