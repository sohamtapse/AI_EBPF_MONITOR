"""
event_store.py  —  Step 3: JSON event pipeline + SQLite storage + rolling windows
==================================================================================

Responsibilities
----------------
1. Build a canonical Python dict for every raw BPF event.
2. Persist each event as one row in a local SQLite database (events.db).
3. Maintain a per-pid rolling window (deque[maxlen=50]) for LLM triage.
4. Expose helpers used by monitor.py callbacks and llm_triage.py.

Database schema
---------------
    Table: events
      id          INTEGER PRIMARY KEY AUTOINCREMENT
      ts          TEXT        -- ISO-8601 timestamp
      ts_epoch    REAL        -- Unix float for range queries
      event_type  TEXT        -- EXEC / FORK / EXIT / OPEN / NET_TCP
      pid         INTEGER
      ppid        INTEGER
      comm        TEXT
      container_id TEXT       -- Docker short-ID or "host"
      cgroup_id   INTEGER
      filename    TEXT        -- OPEN only
      argv        TEXT        -- EXEC only
      dst_ip      TEXT        -- NET_TCP only
      dst_port    INTEGER     -- NET_TCP only
      hostname    TEXT        -- NET_TCP only (resolved)
      extra       TEXT        -- JSON blob for future fields

Rolling window
--------------
    _windows: dict[pid -> deque[event_dict, maxlen=WINDOW_SIZE]]

    get_window(pid)  -> list of last N event dicts for that pid
    get_all_windows() -> dict[pid -> list]   (snapshot for LLM triage)
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time

try:
    import file_owner
except ImportError:
    from . import file_owner
from collections import deque
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)

# ── tunables ─────────────────────────────────────────────────────────────────

DB_PATH      = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "events.db"
)
WINDOW_SIZE  = 50   # events kept per pid in the rolling window

# Commit batching: one fsync-ish commit per event caps throughput at a few
# thousand events/s and makes the kernel ring buffers overflow during bursts.
# Rows are committed when COMMIT_EVERY_N are pending or COMMIT_EVERY_S has
# passed; monitor.py also calls flush() after every perf-buffer poll.
COMMIT_EVERY_N = 256
COMMIT_EVERY_S = 0.1

# ── SQLite connection (per-thread) ────────────────────────────────────────────

_local = threading.local()
_pending = 0
_last_commit = 0.0
_db_init_lock = threading.Lock()
_db_initialized = False


def _get_conn() -> sqlite3.Connection:
    """Return a thread-local SQLite connection, creating it if needed."""
    global _db_initialized
    if not hasattr(_local, "conn") or _local.conn is None:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")   # concurrent readers
        conn.execute("PRAGMA synchronous=NORMAL")  # fast but safe
        _local.conn = conn

    # Create table once (guarded by a process-level lock)
    with _db_init_lock:
        if not _db_initialized:
            _create_schema(_local.conn)
            _db_initialized = True
            file_owner.give_back(DB_PATH, DB_PATH + "-wal", DB_PATH + "-shm")

    return _local.conn


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           TEXT    NOT NULL,
            ts_epoch     REAL    NOT NULL,
            event_type   TEXT    NOT NULL,
            pid          INTEGER NOT NULL,
            ppid         INTEGER,
            comm         TEXT,
            container_id TEXT    DEFAULT 'host',
            cgroup_id    INTEGER,
            filename     TEXT,
            argv         TEXT,
            open_flags   INTEGER DEFAULT 0,
            dst_ip       TEXT,
            dst_port     INTEGER,
            hostname     TEXT,
            extra        TEXT
        )
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_pid  ON events(pid)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts_epoch)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)"
    )
    conn.commit()


# ── rolling windows ───────────────────────────────────────────────────────────

_window_lock = threading.Lock()
_windows: dict[int, deque] = {}        # pid -> deque[event_dict]
_ppid_windows: dict[int, deque] = {}   # ppid -> deque[event_dict] (child process burst aggregation)
_pid_to_comm: dict[int, str] = {}      # pid -> comm cache


def _push_to_window(pid: int, event: dict) -> None:
    with _window_lock:
        if pid not in _windows:
            _windows[pid] = deque(maxlen=WINDOW_SIZE)
        _windows[pid].append(event)

        comm = event.get("comm")
        if comm:
            _pid_to_comm[pid] = comm

        ppid = event.get("ppid")
        if ppid and ppid > 1:
            if ppid not in _ppid_windows:
                _ppid_windows[ppid] = deque(maxlen=WINDOW_SIZE * 2)
            _ppid_windows[ppid].append(event)


def get_window(pid: int) -> list[dict]:
    """Return a snapshot of the rolling window for *pid* (oldest first)."""
    with _window_lock:
        dq = _windows.get(pid)
        return list(dq) if dq else []


def get_ppid_window(ppid: int) -> list[dict]:
    """Return a snapshot of child events grouped under *ppid* (oldest first)."""
    with _window_lock:
        dq = _ppid_windows.get(ppid)
        return list(dq) if dq else []


def get_comm_for_pid(pid: int) -> str:
    """Return cached comm for a given PID if known."""
    with _window_lock:
        return _pid_to_comm.get(pid, "")


def get_all_windows() -> dict[int, list[dict]]:
    """Return a snapshot of all non-empty windows."""
    with _window_lock:
        return {pid: list(dq) for pid, dq in _windows.items() if dq}


# ── event dict builders ───────────────────────────────────────────────────────

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _now_epoch() -> float:
    return datetime.now(timezone.utc).timestamp()


def build_process_event(
    ev_type: str,
    pid:     int,
    ppid:    int,
    comm:    str,
    container_id: str,
    cgroup_id:    int,
    filename: str = "",
    argv:     str = "",
    open_flags: int = 0,
    extra:    Optional[dict] = None,
) -> dict:
    """Build a canonical event dict for EXEC / FORK / EXIT / OPEN events."""
    d: dict[str, Any] = {
        "ts":           _now_iso(),
        "ts_epoch":     _now_epoch(),
        "event_type":   ev_type,
        "pid":          pid,
        "ppid":         ppid,
        "comm":         comm,
        "container_id": container_id,
        "cgroup_id":    cgroup_id,
        "filename":     filename or None,
        "argv":         argv     or None,
        "open_flags":   open_flags,
        "dst_ip":       None,
        "dst_port":     None,
        "hostname":     None,
        "extra":        json.dumps(extra) if extra else None,
    }
    return d


def build_net_event(
    pid:          int,
    comm:         str,
    container_id: str,
    cgroup_id:    int,
    dst_ip:       str,
    dst_port:     int,
    hostname:     str = "",
    argv:         str = "",
    extra:        Optional[dict] = None,
) -> dict:
    """Build a canonical event dict for NET_TCP events."""
    d: dict[str, Any] = {
        "ts":           _now_iso(),
        "ts_epoch":     _now_epoch(),
        "event_type":   "NET_TCP",
        "pid":          pid,
        "ppid":         None,
        "comm":         comm,
        "container_id": container_id,
        "cgroup_id":    cgroup_id,
        "filename":     None,
        "argv":         argv or None,
        "open_flags":   0,
        "dst_ip":       dst_ip,
        "dst_port":     dst_port,
        "hostname":     hostname or None,
        "extra":        json.dumps(extra) if extra else None,
    }
    return d


# ── persist ───────────────────────────────────────────────────────────────────

def persist(event: dict) -> None:
    """Write *event* dict to SQLite and push it onto the rolling window.

    Non-blocking with respect to the BPF poll loop — SQLite WAL mode
    keeps writes fast enough (< 1 ms typical).
    """
    try:
        conn = _get_conn()
        conn.execute(
            """
            INSERT INTO events
                (ts, ts_epoch, event_type, pid, ppid, comm, container_id,
                 cgroup_id, filename, argv, open_flags,
                 dst_ip, dst_port, hostname, extra)
            VALUES
                (:ts, :ts_epoch, :event_type, :pid, :ppid, :comm,
                 :container_id, :cgroup_id, :filename, :argv, :open_flags,
                 :dst_ip, :dst_port, :hostname, :extra)
            """,
            event,
        )
        global _pending
        _pending += 1
        if _pending >= COMMIT_EVERY_N or time.monotonic() - _last_commit >= COMMIT_EVERY_S:
            flush()
    except Exception as exc:
        logger.warning("event_store.persist failed: %s", exc)

    pid = event.get("pid")
    if pid is not None:
        _push_to_window(int(pid), event)


def flush() -> None:
    """Commit pending rows (call from the thread that calls persist())."""
    global _pending, _last_commit
    if _pending:
        try:
            _get_conn().commit()
        except Exception as exc:
            logger.warning("event_store.flush failed: %s", exc)
        _pending = 0
    _last_commit = time.monotonic()


# ── query helpers (used by dashboard / triage) ────────────────────────────────

def recent_events(n: int = 100, event_type: Optional[str] = None) -> list[dict]:
    """Return the *n* most recent events from SQLite, newest first."""
    conn = _get_conn()
    if event_type:
        rows = conn.execute(
            "SELECT * FROM events WHERE event_type=? ORDER BY ts_epoch DESC LIMIT ?",
            (event_type, n),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY ts_epoch DESC LIMIT ?",
            (n,),
        ).fetchall()

    cols = [d[0] for d in conn.execute("SELECT * FROM events LIMIT 0").description]
    return [dict(zip(cols, row)) for row in rows]
