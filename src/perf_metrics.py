"""
perf_metrics.py  --  Step 8: pipeline latency + monitor resource accounting
==========================================================================

Records how long each event takes to move through the pipeline:

    kernel capture (bpf_ktime_get_ns)
        -> userspace receive        stage "capture_to_recv"
        -> SQLite write done        stage "recv_to_stored", "capture_to_stored"
        -> triage queue / LLM       stage "triage_queue", "llm_call"
        -> LLM verdict              stage "capture_to_verdict"   (end-to-end)

bpf_ktime_get_ns() and time.monotonic_ns() both read CLOCK_MONOTONIC on
Linux, so kernel and userspace timestamps are directly comparable.

A snapshot (latency percentiles + monitor CPU / memory + perf-buffer sizes)
is written to <repo>/overhead.json every SNAPSHOT_INTERVAL_S seconds and on
exit.  tests/overhead/measure_overhead.py reads it for the report.

Public API
----------
    perf_metrics.now_ns()                      -> int  (CLOCK_MONOTONIC)
    perf_metrics.record(stage, duration_ns)
    perf_metrics.start(perf_buffer_pages)      # call once at monitor startup
    perf_metrics.write_snapshot()              # also called automatically
"""

from __future__ import annotations

import atexit
import json
import os
import threading
import time
from collections import deque

try:
    import file_owner
except ImportError:
    from . import file_owner

SNAPSHOT_PATH = os.environ.get(
    "OVERHEAD_SNAPSHOT",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "overhead.json"),
)
SNAPSHOT_INTERVAL_S = 10
MAX_SAMPLES = 50_000          # per stage; oldest samples are dropped

STAGES = (
    "capture_to_recv",
    "recv_to_stored",
    "capture_to_stored",
    "triage_queue",
    "llm_call",
    "capture_to_verdict",
)

_lock = threading.Lock()
_samples: dict[str, deque] = {s: deque(maxlen=MAX_SAMPLES) for s in STAGES}
_counts: dict[str, int] = {s: 0 for s in STAGES}
_lost: dict[str, int] = {}          # perf buffer name -> events dropped by kernel
_received: dict[str, int] = {}      # perf buffer name -> events delivered

_start_wall = time.time()
_start_mono = time.monotonic()
_start_cpu = 0.0
_perf_pages: dict[str, int] = {}
_prog_names: dict[int, str] = {}   # kernel prog id -> full BCC function name
_started = False


def now_ns() -> int:
    """CLOCK_MONOTONIC in ns: same clock as bpf_ktime_get_ns()."""
    return time.monotonic_ns()


def record(stage: str, duration_ns: int) -> None:
    """Add one latency sample (ns).  Negative / absurd values are ignored."""
    if duration_ns < 0 or duration_ns > 3_600 * 10**9:
        return
    with _lock:
        dq = _samples.get(stage)
        if dq is None:
            dq = _samples[stage] = deque(maxlen=MAX_SAMPLES)
            _counts[stage] = 0
        dq.append(duration_ns)
        _counts[stage] += 1


def record_lost(buffer: str, n: int) -> None:
    """Kernel reported *n* events dropped on *buffer* (ring full)."""
    with _lock:
        _lost[buffer] = _lost.get(buffer, 0) + n


def count_received(buffer: str, n: int = 1) -> None:
    with _lock:
        _received[buffer] = _received.get(buffer, 0) + n


def loss_summary() -> dict:
    with _lock:
        names = set(_lost) | set(_received)
        out = {}
        for nm in sorted(names):
            got, lost = _received.get(nm, 0), _lost.get(nm, 0)
            out[nm] = {
                "received": got,
                "lost": lost,
                "loss_pct": round(100.0 * lost / (got + lost), 3) if got + lost else 0.0,
            }
        return out


def _percentile(sorted_vals: list, p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def latency_summary() -> dict:
    """Per-stage stats in milliseconds over the retained samples."""
    with _lock:
        snap = {s: (list(dq), _counts[s]) for s, dq in _samples.items()}
    out = {}
    for stage, (vals, total) in snap.items():
        if not vals:
            out[stage] = {"n": 0}
            continue
        vals.sort()
        ms = 1e6
        out[stage] = {
            "n":       total,
            "n_kept":  len(vals),
            "mean_ms": round(sum(vals) / len(vals) / ms, 4),
            "p50_ms":  round(_percentile(vals, 50) / ms, 4),
            "p95_ms":  round(_percentile(vals, 95) / ms, 4),
            "p99_ms":  round(_percentile(vals, 99) / ms, 4),
            "max_ms":  round(vals[-1] / ms, 4),
        }
    return out


def _proc_status() -> dict:
    """RSS / peak RSS / threads of this process from /proc/self/status."""
    want = {"VmRSS": "rss_kb", "VmHWM": "peak_rss_kb", "Threads": "threads"}
    out = {}
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                key, _, val = line.partition(":")
                if key in want:
                    out[want[key]] = int(val.split()[0])
    except OSError:
        pass
    return out


def _process_stats() -> dict:
    t = os.times()
    cpu_s = (t.user + t.system) - _start_cpu
    wall_s = max(time.monotonic() - _start_mono, 1e-9)
    stats = {
        "cpu_seconds":      round(cpu_s, 3),
        "cpu_pct_one_core": round(100.0 * cpu_s / wall_s, 2),
        "cpu_pct_all_cores": round(100.0 * cpu_s / wall_s / (os.cpu_count() or 1), 2),
    }
    stats.update(_proc_status())
    return stats


def _perf_buffer_stats() -> dict:
    """Kernel memory pinned by perf ring buffers: (pages + 1 meta page) per CPU."""
    page = os.sysconf("SC_PAGE_SIZE")
    ncpu = os.cpu_count() or 1
    bufs = {
        name: {"pages_per_cpu": n, "bytes_total": (n + 1) * page * ncpu}
        for name, n in _perf_pages.items()
    }
    return {
        "buffers": bufs,
        "bytes_total": sum(b["bytes_total"] for b in bufs.values()),
    }


def bpf_prog_names(funcs: dict) -> dict[int, str]:
    """Map kernel prog id -> full function name for BCC's loaded programs.

    The kernel truncates program names to 15 chars (both packet tracepoints
    show up as "tracepoint__net"), so the overhead script uses this map to
    label bpftool's per-program stats.
    """
    out = {}
    for name, fn in funcs.items():
        try:
            with open(f"/proc/self/fdinfo/{fn.fd}") as fh:
                for line in fh:
                    if line.startswith("prog_id:"):
                        key = name.decode() if isinstance(name, bytes) else str(name)
                        out[int(line.split()[1])] = key
                        break
        except (OSError, ValueError, AttributeError):
            continue
    return out


def write_snapshot(path: str = SNAPSHOT_PATH) -> None:
    snap = {
        "pid":            os.getpid(),
        "started":        _start_wall,
        "written":        time.time(),
        "uptime_s":       round(time.monotonic() - _start_mono, 1),
        "latency":        latency_summary(),
        "event_loss":     loss_summary(),
        "process":        _process_stats(),
        "perf_buffers":   _perf_buffer_stats(),
        "bpf_prog_names": {str(k): v for k, v in _prog_names.items()},
    }
    tmp = path + ".tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(snap, fh, indent=2)
        file_owner.give_back(tmp)
        os.replace(tmp, path)
    except OSError:
        pass


def _snapshot_loop() -> None:
    while True:
        time.sleep(SNAPSHOT_INTERVAL_S)
        write_snapshot()


def start(perf_buffer_pages: dict | None = None, bpf_funcs: dict | None = None) -> None:
    """Begin accounting.

    perf_buffer_pages: {buffer name: page_cnt}
    bpf_funcs:         BPF.funcs from BCC, to record prog id -> name
    """
    global _started, _start_cpu, _start_mono, _start_wall
    if _started:
        return
    _started = True
    t = os.times()
    _start_cpu = t.user + t.system
    _start_mono = time.monotonic()
    _start_wall = time.time()
    _perf_pages.update(perf_buffer_pages or {})
    _prog_names.update(bpf_prog_names(bpf_funcs or {}))
    threading.Thread(target=_snapshot_loop, daemon=True, name="perf-metrics").start()
    atexit.register(write_snapshot)
