"""
container_map.py  —  Step 2: cgroup_id → container identity resolution
========================================================================

Builds and maintains a live mapping:

    cgroup_id (u64 from bpf_get_current_cgroup_id())
        →  container_id  (12-char Docker short-ID, or "host")

Strategy
--------
The kernel assigns each cgroup a unique integer ID.  When Docker creates
a container it creates a cgroup hierarchy like:

    /sys/fs/cgroup/.../docker/<64-hex-char-container-id>/cgroup.events

We walk /sys/fs/cgroup and, for every directory whose path contains a
64-hex-char Docker container ID, we:

  1. Read the cgroup id from  <cgroup_dir>/cgroup.id  (cgroupv2), or
     fall back to  <cgroup_dir>/tasks        (cgroupv1).

  Cgroupv2 writes a decimal integer into "cgroup.id" which matches
  exactly what bpf_get_current_cgroup_id() returns.

  For cgroupv1 we use the numeric inode of the directory as a
  surrogate (kernel also uses it, though it is a softer match).

The map is refreshed on startup and then every REFRESH_INTERVAL_S
seconds in a daemon thread so new containers are picked up live.

Public API
----------
    start()                 -> start background refresh thread (idempotent)
    get_container(cgroup_id: int) -> str   ("host" if not in map)
    snapshot() -> dict[int, str]           (copy of current map)
"""

from __future__ import annotations

import os
import re
import threading
import time
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# ── constants ────────────────────────────────────────────────────────────────

CGROUP_ROOT         = "/sys/fs/cgroup"
REFRESH_INTERVAL_S  = 5          # seconds between full re-scans
_DOCKER_ID_RE       = re.compile(r"[0-9a-f]{64}")   # 64-hex container ID
_CGROUP_V2_ID_FILE  = "cgroup.id"                    # cgroupv2 only

# ── internal state ────────────────────────────────────────────────────────────

_lock: threading.Lock         = threading.Lock()
_map:  dict                   = {}      # cgroup_id (int) -> container_id (str)
_thread: Optional[threading.Thread] = None


# ── cgroupv2 id reader ────────────────────────────────────────────────────────

def _read_cgroupv2_id(cgroup_dir: str) -> Optional[int]:
    """Read the kernel cgroup id from <cgroup_dir>/cgroup.id (cgroupv2).

    Returns None if the file does not exist (cgroupv1 hierarchy).
    """
    id_path = os.path.join(cgroup_dir, _CGROUP_V2_ID_FILE)
    try:
        with open(id_path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _read_cgroupv1_inode(cgroup_dir: str) -> Optional[int]:
    """Use the directory inode as a cgroupv1 surrogate ID.

    The BPF helper bpf_get_current_cgroup_id() returns the cgroupv2 id.
    On a pure cgroupv1 system it returns 1 (root).  This fallback is
    kept for completeness but is rarely useful in practice.
    """
    try:
        return os.stat(cgroup_dir).st_ino
    except OSError:
        return None


# ── docker container id extractor ─────────────────────────────────────────────

def _container_id_from_path(path: str) -> Optional[str]:
    """Extract a 64-char Docker container ID from a cgroup path.

    Docker and containerd both create cgroup paths of the form:
        .../docker/<64-hex>
        .../containerd/<64-hex>
        .../<64-hex>   (bare container path in cgroupv2)
    We return the last 64-char hex token found in the path.
    """
    matches = _DOCKER_ID_RE.findall(path)
    return matches[-1] if matches else None


# ── scanner ───────────────────────────────────────────────────────────────────

def _scan_cgroups() -> dict:
    """Walk /sys/fs/cgroup and return a fresh cgroup_id -> container_id map."""
    new_map = {}

    try:
        for root, dirs, files in os.walk(CGROUP_ROOT, followlinks=False):
            container_id = _container_id_from_path(root)
            if not container_id:
                continue

            # Try cgroupv2 first (preferred — exact match with BPF helper)
            cid = _read_cgroupv2_id(root)
            if cid is None:
                # Fall back to inode for cgroupv1 mounts
                cid = _read_cgroupv1_inode(root)
            if cid is None:
                continue

            short_id = container_id[:12]   # Docker-style short ID
            new_map[cid] = short_id

    except PermissionError as exc:
        logger.debug("cgroup scan: permission denied: %s", exc)
    except Exception as exc:
        logger.warning("cgroup scan error: %s", exc)

    return new_map


# ── background refresh thread ─────────────────────────────────────────────────

def _refresh_loop() -> None:
    """Daemon thread: rebuild the map every REFRESH_INTERVAL_S seconds."""
    while True:
        try:
            new_map = _scan_cgroups()
            with _lock:
                _map.clear()
                _map.update(new_map)
            logger.debug("container_map: %d container(s) tracked", len(new_map))
        except Exception as exc:
            logger.warning("container_map refresh failed: %s", exc)

        time.sleep(REFRESH_INTERVAL_S)


# ── public API ────────────────────────────────────────────────────────────────

def start() -> None:
    """Start the background refresh thread (idempotent — safe to call twice)."""
    global _thread
    with _lock:
        if _thread is not None and _thread.is_alive():
            return   # already running

    # Do one synchronous scan before the thread starts so the map is
    # populated before the first BPF event arrives.
    initial = _scan_cgroups()
    with _lock:
        _map.update(initial)

    _thread = threading.Thread(
        target=_refresh_loop,
        daemon=True,
        name="container-map-refresh",
    )
    _thread.start()
    logger.info("container_map: started (found %d container(s))", len(initial))


def get_container(cgroup_id: int) -> str:
    """Return the Docker short container ID for *cgroup_id*, or 'host'.

    Always returns immediately (no I/O).
    """
    with _lock:
        return _map.get(cgroup_id, "host")


def snapshot() -> dict:
    """Return a copy of the current cgroup_id -> container_id map."""
    with _lock:
        return dict(_map)
