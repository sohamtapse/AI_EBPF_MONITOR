#!/usr/bin/env python3
"""
tests/overhead/measure_overhead.py  --  Step 8: overhead measurement
====================================================================

Two things reviewers expect in an eBPF security paper:

  1. Cost of the monitor under load
       * eBPF probes alone: per-probe invocations, ns/invocation and CPU share,
         from the kernel's own BPF run-time stats (bpftool prog show,
         kernel.bpf_stats_enabled=1)
       * kernel memory: BPF maps + perf ring buffers
       * monitor.py userspace CPU and RSS
       * workload slowdown: the same stress workload run without and with the
         monitor (exec loop "fork-bomb-lite", file create/write/read, TCP
         connects on loopback, plus sysbench cpu if installed)

  2. End-to-end latency, p50/p95/p99
       event capture (kernel) -> userspace -> SQLite write -> LLM verdict
     Recorded by the monitor itself in overhead.json (src/perf_metrics.py)
     and per LLM call in triage.jsonl (queue_ms, latency_ms, e2e_ms).

Usage (as root; nothing else busy on the machine)
-----
  # 1. baseline: monitor NOT running
  sudo python3 tests/overhead/measure_overhead.py run --label baseline

  # 2. start the monitor in another terminal (output to /dev/null is fairer,
  #    terminal printing alone costs a lot):
  #       sudo python3 src/monitor.py > /dev/null
  sudo python3 tests/overhead/measure_overhead.py run --label monitored

  # 3. stop the monitor (Ctrl+C writes a final overhead.json), then:
  python3 tests/overhead/measure_overhead.py report

Results: overhead_runs.jsonl (one line per run) and overhead_report.md.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RUNS_PATH = os.path.join(REPO, "overhead_runs.jsonl")
SNAPSHOT_PATH = os.path.join(REPO, "overhead.json")
TRIAGE_PATH = os.path.join(REPO, "triage.jsonl")
REPORT_PATH = os.path.join(REPO, "overhead_report.md")
STATS_SYSCTL = "/proc/sys/kernel/bpf_stats_enabled"
CLK_TCK = os.sysconf("SC_CLK_TCK")


# ═════════════════════════════════════════════════════════════════════
#  Workloads
# ═════════════════════════════════════════════════════════════════════

def wl_exec(n: int) -> int:
    """fork-bomb-lite: n x fork+exec of /bin/true (EXEC/FORK/EXIT probes)."""
    true_bin = shutil.which("true") or "/bin/true"
    for _ in range(n):
        pid = os.posix_spawn(true_bin, [true_bin], os.environ)
        os.waitpid(pid, 0)
    return n


def wl_file(n: int) -> int:
    """n x (create+write, reopen+read) in a temp dir (OPEN probe). Returns opens."""
    with tempfile.TemporaryDirectory(prefix="ovh_") as d:
        for i in range(n):
            path = os.path.join(d, f"f{i % 256}")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, b"x" * 512)
            os.close(fd)
            fd = os.open(path, os.O_RDONLY)
            os.read(fd, 512)
            os.close(fd)
    return 2 * n


def wl_net(n: int) -> int:
    """n x TCP connect+close to a loopback listener (NET_TCP + packet probes)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(512)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def acceptor():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=acceptor, daemon=True)
    t.start()
    for _ in range(n):
        s = socket.create_connection(("127.0.0.1", port))
        s.close()
    stop.set()
    t.join(timeout=2)
    srv.close()
    return n


def wl_sysbench(seconds: int) -> float | None:
    """sysbench cpu events/s (pure CPU, mostly unaffected by probes)."""
    if not shutil.which("sysbench"):
        return None
    out = subprocess.run(
        ["sysbench", "cpu", f"--time={seconds}", "--threads=1", "run"],
        capture_output=True, text=True,
    ).stdout
    for line in out.splitlines():
        if "events per second" in line:
            return float(line.split(":")[1])
    return None


def timed(fn, n: int, repeat: int) -> dict:
    rates = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        ops = fn(n)
        rates.append(ops / (time.perf_counter() - t0))
    return {
        "ops_per_s_median": round(statistics.median(rates), 1),
        "ops_per_s_runs": [round(r, 1) for r in rates],
    }


# ═════════════════════════════════════════════════════════════════════
#  Monitor / kernel stats
# ═════════════════════════════════════════════════════════════════════

def find_bpftool() -> str | None:
    cands = [shutil.which("bpftool")]
    tools = "/usr/lib"
    if os.path.isdir(tools):
        cands += sorted(
            (os.path.join(tools, d, "bpftool") for d in os.listdir(tools)
             if d.startswith("linux-tools")),
            reverse=True,
        )
    for c in cands:
        if c and os.path.exists(c):
            r = subprocess.run([c, "version"], capture_output=True)
            if r.returncode == 0:
                return c
    return None


def bpftool_json(bpftool: str, what: str) -> list:
    r = subprocess.run([bpftool, what, "show", "-j"], capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except json.JSONDecodeError:
        return []


def find_monitor_pid() -> int | None:
    """monitor.py's python process (not the sudo wrapper)."""
    try:
        with open(SNAPSHOT_PATH) as fh:
            pid = json.load(fh).get("pid")
        if pid and _is_monitor(pid):
            return pid
    except (OSError, ValueError):
        pass
    for d in os.listdir("/proc"):
        if d.isdigit() and int(d) != os.getpid() and _is_monitor(int(d)):
            return int(d)
    return None


def _is_monitor(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/comm") as fh:
            comm = fh.read().strip()
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            cmd = fh.read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return False
    return comm.startswith("python") and "monitor.py" in cmd


def proc_cpu_s(pid: int) -> float:
    with open(f"/proc/{pid}/stat") as fh:
        fields = fh.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / CLK_TCK   # utime + stime


def proc_rss_kb(pid: int) -> dict:
    out = {}
    with open(f"/proc/{pid}/status") as fh:
        for line in fh:
            k, _, v = line.partition(":")
            if k in ("VmRSS", "VmHWM"):
                out[k] = int(v.split()[0])
    return out


def bpf_ids_of(pid: int) -> tuple[set, set]:
    """(prog ids, map ids) held open by *pid*, read from /proc/<pid>/fdinfo.

    bpftool's "pids" field needs kernel BPF-iterator support and is often
    empty, so ownership is taken from the process's own file descriptors.
    """
    progs, maps = set(), set()
    fd_dir = f"/proc/{pid}/fdinfo"
    for fd in os.listdir(fd_dir):
        try:
            with open(os.path.join(fd_dir, fd)) as fh:
                for line in fh:
                    if line.startswith("prog_id:"):
                        progs.add(int(line.split()[1]))
                    elif line.startswith("map_id:"):
                        maps.add(int(line.split()[1]))
        except (OSError, ValueError):
            continue
    return progs, maps


def prog_names_from_snapshot() -> dict:
    try:
        with open(SNAPSHOT_PATH) as fh:
            return {int(k): v for k, v in json.load(fh).get("bpf_prog_names", {}).items()}
    except (OSError, ValueError):
        return {}


# ═════════════════════════════════════════════════════════════════════
#  run
# ═════════════════════════════════════════════════════════════════════

def give_back(path: str) -> None:
    """When run via sudo, chown an output file back to the invoking user."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and gid and os.path.exists(path):
        try:
            os.chown(path, int(uid), int(gid))
        except OSError:
            pass


def cmd_run(a) -> None:
    is_root = os.geteuid() == 0
    mon_pid = find_monitor_pid()
    bpftool = find_bpftool() if is_root else None
    print(f"[*] label={a.label}  monitor pid={mon_pid or 'not running'}  "
          f"root={is_root}  bpftool={bpftool or '-'}")
    if a.label != "baseline" and not mon_pid:
        print("[!] monitor.py does not seem to be running; this run will look like a baseline")
    if mon_pid and not (is_root and bpftool):
        print("[!] run as root with bpftool installed to collect per-probe stats")

    prev_stats = None
    probes_before = maps = None
    if mon_pid and is_root and bpftool:
        with open(STATS_SYSCTL) as fh:
            prev_stats = fh.read().strip()
        with open(STATS_SYSCTL, "w") as fh:
            fh.write("1")
        prog_ids, map_ids = bpf_ids_of(mon_pid)
        probes_before = {p["id"]: p for p in bpftool_json(bpftool, "prog") if p["id"] in prog_ids}

    cpu_before = proc_cpu_s(mon_pid) if mon_pid else None
    t0 = time.perf_counter()
    try:
        results = {
            "exec":    timed(wl_exec, a.execs,    a.repeat),
            "file":    timed(wl_file, a.files,    a.repeat),
            "connect": timed(wl_net,  a.connects, a.repeat),
        }
        sb = wl_sysbench(a.sysbench_s)
        if sb is not None:
            results["sysbench_cpu"] = {"ops_per_s_median": sb}
        wall = time.perf_counter() - t0

        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "label": a.label,
            "monitor_running": bool(mon_pid),
            "ncpu": os.cpu_count(),
            "kernel": os.uname().release,
            "params": {"execs": a.execs, "files": a.files,
                       "connects": a.connects, "repeat": a.repeat},
            "wall_s": round(wall, 2),
            "workload": results,
        }

        if mon_pid:
            cpu = proc_cpu_s(mon_pid) - cpu_before
            record["monitor_process"] = {
                "cpu_s": round(cpu, 3),
                "cpu_pct_one_core": round(100 * cpu / wall, 2),
                **{k.lower(): v for k, v in proc_rss_kb(mon_pid).items()},
            }

        if probes_before is not None:
            names = prog_names_from_snapshot()
            probes = []
            for p in bpftool_json(bpftool, "prog"):
                b = probes_before.get(p["id"])
                if not b:
                    continue
                cnt = p.get("run_cnt", 0) - b.get("run_cnt", 0)
                ns = p.get("run_time_ns", 0) - b.get("run_time_ns", 0)
                probes.append({
                    "id": p["id"],
                    "name": names.get(p["id"], p.get("name", "?")),
                    "run_cnt": cnt,
                    "run_time_ms": round(ns / 1e6, 3),
                    "avg_ns": round(ns / cnt, 1) if cnt else 0,
                    "cpu_pct_one_core": round(100 * ns / (wall * 1e9), 4),
                    "bytes_memlock": p.get("bytes_memlock", 0),
                })
            total_ns = sum(x["run_time_ms"] for x in probes) * 1e6
            maps = [m for m in bpftool_json(bpftool, "map") if m["id"] in map_ids]
            record["probes"] = sorted(probes, key=lambda x: -x["run_time_ms"])
            record["probes_total"] = {
                "run_cnt": sum(x["run_cnt"] for x in probes),
                "run_time_ms": round(total_ns / 1e6, 3),
                "cpu_pct_one_core": round(100 * total_ns / (wall * 1e9), 4),
                "cpu_pct_all_cores": round(100 * total_ns / (wall * 1e9) / os.cpu_count(), 4),
            }
            record["kernel_memory"] = {
                "prog_bytes": sum(x["bytes_memlock"] for x in probes),
                "map_bytes": sum(m.get("bytes_memlock", 0) for m in maps),
                "maps": {m.get("name", str(m["id"])): m.get("bytes_memlock", 0) for m in maps},
            }
    finally:
        if prev_stats is not None:
            with open(STATS_SYSCTL, "w") as fh:
                fh.write(prev_stats)

    with open(RUNS_PATH, "a") as fh:
        fh.write(json.dumps(record) + "\n")
    give_back(RUNS_PATH)

    for k, v in results.items():
        print(f"    {k:<13} {v['ops_per_s_median']:>12,.1f} ops/s")
    if "probes_total" in record:
        pt = record["probes_total"]
        print(f"    probes: {pt['run_cnt']:,} runs, {pt['run_time_ms']:.1f} ms, "
              f"{pt['cpu_pct_one_core']:.3f}% of one core")
    print(f"[+] appended to {RUNS_PATH}")


# ═════════════════════════════════════════════════════════════════════
#  report
# ═════════════════════════════════════════════════════════════════════

def load_jsonl(path: str) -> list:
    out = []
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def pct(vals: list, p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    k = (len(s) - 1) * p / 100
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def fmt_bytes(n: float) -> str:
    for u in ("B", "KiB", "MiB", "GiB"):
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TiB"


def cmd_report(a) -> None:
    runs = load_jsonl(a.runs)
    base = [r for r in runs if not r.get("monitor_running")]
    mon = [r for r in runs if r.get("monitor_running")]
    L: list[str] = [f"# Overhead report  ({datetime.now():%Y-%m-%d %H:%M})", ""]

    # ── 1. workload slowdown ───────────────────────────────────────
    if base or mon:
        b, m = (base[-1] if base else None), (mon[-1] if mon else None)
        ref = m or b
        L += [f"## 1. Workload throughput (kernel {ref['kernel']}, {ref['ncpu']} CPUs, "
              f"median of {ref['params']['repeat']} runs)", "",
              "| workload | baseline ops/s | monitored ops/s | overhead |",
              "|---|---:|---:|---:|"]
        for k in ("exec", "file", "connect", "sysbench_cpu"):
            bv = b["workload"].get(k, {}).get("ops_per_s_median") if b else None
            mv = m["workload"].get(k, {}).get("ops_per_s_median") if m else None
            if bv is None and mv is None:
                continue
            ovh = f"{100 * (bv - mv) / bv:+.1f} %" if bv and mv else "-"
            num = lambda v: f"{v:,.1f}" if v is not None else "-"
            L.append(f"| {k} | {num(bv)} | {num(mv)} | {ovh} |")
        L.append("")
        L.append("Overhead = throughput lost while the monitor runs (higher = more costly).")
        L.append("")

        # ── 2. probe cost ──────────────────────────────────────────
        if m and m.get("probes"):
            pt = m["probes_total"]
            L += ["## 2. eBPF probe cost during the monitored run", "",
                  "| probe | invocations | avg ns/run | total ms | CPU % (1 core) |",
                  "|---|---:|---:|---:|---:|"]
            for p in m["probes"]:
                L.append(f"| {p['name']} | {p['run_cnt']:,} | {p['avg_ns']:,.0f} | "
                         f"{p['run_time_ms']:,.2f} | {p['cpu_pct_one_core']:.4f} |")
            L.append(f"| **total** | {pt['run_cnt']:,} | | {pt['run_time_ms']:,.2f} | "
                     f"{pt['cpu_pct_one_core']:.4f} |")
            L += ["", f"All probes together: {pt['cpu_pct_all_cores']:.4f} % of total "
                  f"CPU capacity ({m['ncpu']} cores) over {m['wall_s']} s.", ""]
        if m and m.get("monitor_process"):
            mp = m["monitor_process"]
            L += ["## 3. Monitor resource use during the monitored run", "",
                  f"- monitor.py userspace CPU: {mp['cpu_pct_one_core']:.1f} % of one core "
                  f"({mp['cpu_s']} s over {m['wall_s']} s)",
                  f"- monitor.py RSS: {mp.get('vmrss', 0) / 1024:.1f} MiB "
                  f"(peak {mp.get('vmhwm', 0) / 1024:.1f} MiB)"]
            km = m.get("kernel_memory")
            if km:
                L.append(f"- BPF programs: {fmt_bytes(km['prog_bytes'])},  "
                         f"BPF maps: {fmt_bytes(km['map_bytes'])}")
    else:
        L += ["_No workload runs found; run `measure_overhead.py run` first._", ""]

    # ── perf buffers + pipeline latency from the monitor snapshot ───
    snap = None
    if os.path.exists(a.snapshot):
        with open(a.snapshot) as fh:
            snap = json.load(fh)
        pb = snap.get("perf_buffers", {})
        if pb.get("bytes_total"):
            L.append(f"- Perf ring buffers: {fmt_bytes(pb['bytes_total'])} "
                     + "(" + ", ".join(f"{k} {fmt_bytes(v['bytes_total'])}"
                                     for k, v in pb["buffers"].items()) + ")")
    L.append("")

    L += ["## 4. Pipeline latency (from the monitor's overhead.json)", ""]
    if snap:
        labels = {
            "capture_to_recv":    "kernel capture → userspace callback",
            "recv_to_stored":     "callback → SQLite write done",
            "capture_to_stored":  "kernel capture → SQLite write done",
            "triage_queue":       "triage queue wait",
            "llm_call":           "LLM call (verdict)",
            "capture_to_verdict": "**end-to-end: capture → LLM verdict**",
        }
        L += ["| stage | n | p50 ms | p95 ms | p99 ms | max ms |",
              "|---|---:|---:|---:|---:|---:|"]
        for k, label in labels.items():
            s = snap.get("latency", {}).get(k, {})
            if not s.get("n"):
                L.append(f"| {label} | 0 | | | | |")
                continue
            L.append(f"| {label} | {s['n']:,} | {s['p50_ms']:.3f} | {s['p95_ms']:.3f} | "
                     f"{s['p99_ms']:.3f} | {s['max_ms']:.3f} |")
        L += ["", f"Monitor uptime {snap.get('uptime_s')} s; "
              f"average userspace CPU {snap['process'].get('cpu_pct_one_core')} % of one core.", ""]
    else:
        L += [f"_No {os.path.basename(a.snapshot)}; run the monitor first._", ""]

    # ── LLM calls from triage.jsonl ────────────────────────────────
    tri = [r for r in load_jsonl(a.triage) if not r.get("error")]
    if tri:
        L += ["## 5. LLM triage calls (triage.jsonl, successful calls)", "",
              "| metric | n | p50 | p95 | mean |", "|---|---:|---:|---:|---:|"]
        for key, label in (("latency_ms", "LLM latency ms"), ("queue_ms", "queue wait ms"),
                           ("e2e_ms", "capture → verdict ms"),
                           ("prompt_tokens", "prompt tokens"), ("output_tokens", "output tokens")):
            v = [r[key] for r in tri if isinstance(r.get(key), (int, float))]
            if v:
                L.append(f"| {label} | {len(v)} | {pct(v, 50):,.1f} | {pct(v, 95):,.1f} | "
                         f"{statistics.mean(v):,.1f} |")
        L.append("")

    text = "\n".join(L)
    print(text)
    with open(a.out, "w") as fh:
        fh.write(text + "\n")
    give_back(a.out)
    print(f"\n[+] written to {a.out}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the stress workload and record one result")
    r.add_argument("--label", required=True, help="e.g. baseline / monitored")
    r.add_argument("--execs", type=int, default=2000)
    r.add_argument("--files", type=int, default=10000)
    r.add_argument("--connects", type=int, default=2000)
    r.add_argument("--repeat", type=int, default=3)
    r.add_argument("--sysbench-s", type=int, default=10)
    r.set_defaults(func=cmd_run)

    p = sub.add_parser("report", help="build the overhead report")
    p.add_argument("--runs", default=RUNS_PATH)
    p.add_argument("--snapshot", default=SNAPSHOT_PATH)
    p.add_argument("--triage", default=TRIAGE_PATH)
    p.add_argument("--out", default=REPORT_PATH)
    p.set_defaults(func=cmd_report)

    a = ap.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
