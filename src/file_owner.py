"""
file_owner.py  --  give root-written output files back to the invoking user
==========================================================================

The monitor runs as root (sudo).  Files it creates (events.db and its WAL /
SHM files, triage.jsonl, overhead.json) would otherwise be owned by root,
and anything reading them as the normal user, such as the dashboard in
frontend/, cannot open a WAL-mode SQLite database (readers need write
access to the -shm file).  When run via sudo, SUDO_UID / SUDO_GID name the
real user; we chown to them.  Outside sudo this is a no-op.
"""

from __future__ import annotations

import os

_UID = os.environ.get("SUDO_UID")
_GID = os.environ.get("SUDO_GID")


def give_back(*paths: str) -> None:
    """chown each existing path to the sudo-invoking user (best effort)."""
    if os.geteuid() != 0 or not _UID or not _GID:
        return
    for p in paths:
        try:
            if os.path.exists(p):
                os.chown(p, int(_UID), int(_GID))
        except OSError:
            pass
