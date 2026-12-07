#!/usr/bin/env python3

from bcc import BPF
import os
import sys
import signal
import ctypes
import socket
import struct
import subprocess
import threading
import re
import time
import json
from collections import Counter, defaultdict, deque
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# ─── Step 2 + 3 + 4 pipeline ────────────────────────────────────
import container_map   # cgroup_id → container_id resolution
import event_store     # canonical dict + SQLite + rolling windows
import llm_triage      # weighted scorer + fine-tuned LLM triage
import perf_metrics    # Step 8: pipeline latency + overhead accounting
import file_owner      # hand root-written files back to the sudo user
# ─────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────
#  PATH SETUP
# ─────────────────────────────────────────

BPF_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../bpf")

# Order matters: common.h first, then the C modules
BPF_SOURCES = [
    "common.h",
    "exec_monitor.c",
    "file_monitor.c",
    "net_monitor.c",
    # "key_monitor.c",  # temporarily disabled
]

for fname in BPF_SOURCES:
    path = os.path.join(BPF_DIR, fname)
    if not os.path.exists(path):
        print(f"[ERROR] BPF source not found: {path}")
        sys.exit(1)


# ─────────────────────────────────────────
#  ASSEMBLE BPF SOURCE
#  Concatenate common.h + all .c files into
#  one compilation unit for BCC.
# ─────────────────────────────────────────

def assemble_bpf() -> str:
    parts = []
    for fname in BPF_SOURCES:
        path = os.path.join(BPF_DIR, fname)
        with open(path) as f:
            src = f.read()
        parts.append(f"\n/* ──── {fname} ──── */\n")
        parts.append(src)
    return "\n".join(parts)


# ─────────────────────────────────────────
#  COMPILE & LOAD
# ─────────────────────────────────────────

print("[*] Assembling BPF modules…")
bpf_text = assemble_bpf()

print("[*] Compiling BPF program…")
# do_sys_openat2 takes a struct open_how *; legacy do_sys_open takes int flags.
with open("/proc/kallsyms") as _ks:
    _has_openat2 = any(l.rstrip().endswith(" do_sys_openat2") for l in _ks)
b = BPF(text=bpf_text, cflags=[] if _has_openat2 else ["-DOPEN_LEGACY"])
print("[*] BPF program loaded\n")

# ── Step 2: start container identity resolution ───────────────────
container_map.start()
print("[+] Container map started (cgroup_id → container_id)")

# ── Step 3: open / create SQLite event store ──────────────────────
# Touch the DB connection now so the schema is created before events
# start flowing.  DB path: <repo_root>/events.db
event_store._get_conn()
print(f"[+] Event store ready → {event_store.DB_PATH}")

# ── Step 4: start LLM triage pipeline ──────────────────────────────
llm_triage.start()
print(
    f"[+] LLM triage started  "
    f"model={llm_triage.UNSLOTH_MODEL}  "
    f"threshold={llm_triage.SCORE_THRESHOLD}  "
    f"rate_limit={llm_triage.RATE_LIMIT_S}s"
)
if not llm_triage.UNSLOTH_API_KEY:
    print("[!] UNSLOTH_API_KEY not set — local scorer active, LLM calls will fail")


# ─────────────────────────────────────────
#  SYMBOL HELPERS
# ─────────────────────────────────────────

def symbol_exists(sym: str) -> bool:
    r = subprocess.run(
        ["grep", "-cw", sym, "/proc/kallsyms"],
        capture_output=True, text=True,
    )
    return r.returncode == 0 and int(r.stdout.strip()) > 0


def find_symbol(candidates: list) -> str | None:
    for sym in candidates:
        if symbol_exists(sym):
            return sym
    return None


def get_cmdline(pid: int) -> str:
    """Read /proc/<pid>/cmdline and return it as a human-readable string.

    /proc/<pid>/cmdline stores argv NUL-separated; we join with spaces.
    Returns an empty string if the process has already exited or access
    is denied (which is fine — we just won't show ARGV for that event).
    """
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        # cmdline uses NUL as separator; strip trailing NUL and split
        return raw.rstrip(b"\x00").replace(b"\x00", b" ").decode(errors="replace")
    except (OSError, PermissionError):
        return ""


# ─────────────────────────────────────────
#  HOSTNAME RESOLUTION
#
#  Three-layer approach:
#    1. Parse URL directly from ARGV          (fast, synchronous)
#    2. DNS sniffer  — captures port-53 UDP   (accurate, background)
#    3. Reverse DNS  — gethostbyaddr fallback (async, cached)
# ─────────────────────────────────────────

# Shared cache: dotted-quad IP string → hostname string
# '' means "we tried and found nothing"; None means "not tried yet"
_IP_HOST: dict[str, str | None] = {}
_IP_HOST_LOCK = threading.Lock()

# DNS answers seen by the sniffer: domain → {"ips": set, "count": n, "first": t, "last": t}
# (guarded by _IP_HOST_LOCK; capped so a noisy host can't grow it forever)
_DNS_LOG: dict[str, dict] = {}
_DNS_LOG_MAX = 500
_RDNS_POOL = ThreadPoolExecutor(max_workers=6, thread_name_prefix="rdns")


def _hostname_from_argv(argv: str) -> str:
    """Layer 1 — extract hostname from a URL found in the argv string.

    Works for: curl, wget, python -c 'requests.get("...")' etc.
    Returns empty string if no URL token is found.
    """
    for token in argv.split():
        try:
            parsed = urlparse(token)
            if parsed.scheme in ("http", "https", "ftp", "ftps") and parsed.hostname:
                return parsed.hostname
        except Exception:
            pass
    return ""


def _rdns_worker(ip: str) -> None:
    """Layer 3 — reverse DNS worker (runs in thread pool).

    Populates _IP_HOST[ip] with the resolved hostname or '' on failure.
    Short socket timeout so it never blocks the main thread noticeably.
    """
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        hostname = ""
    with _IP_HOST_LOCK:
        # Only write if not already set by the DNS sniffer (which is more accurate)
        if _IP_HOST.get(ip) is None:
            _IP_HOST[ip] = hostname


def resolve_hostname(ip: str) -> str:
    """Return best-known hostname for *ip*, scheduling a lookup if needed.

    Always returns immediately:
      - Returns a cached hostname if already resolved.
      - Returns '' and queues an async reverse-DNS lookup otherwise.
    The DNS sniffer (layer 2) may later populate the cache for future events.
    """
    with _IP_HOST_LOCK:
        cached = _IP_HOST.get(ip)      # None = not tried; '' = tried, no result
    if cached is not None:
        return cached
    # Not seen before — mark as pending and queue reverse DNS
    with _IP_HOST_LOCK:
        _IP_HOST[ip] = None            # mark pending (avoid double submission)
    _RDNS_POOL.submit(_rdns_worker, ip)
    return ""


def _parse_dns_response(payload: bytes) -> list[tuple[str, str]]:
    """Minimal DNS A-record parser.  Returns [(hostname, ip_str), …].

    Only handles A records (type 1); CNAME chains are followed automatically
    because the answer section lists them all before the terminal A record.
    """
    results: list[tuple[str, str]] = []
    if len(payload) < 12:
        return results

    flags    = (payload[2] << 8) | payload[3]
    if not (flags & 0x8000):           # QR bit: must be 1 (response)
        return results

    qd_count = (payload[4] << 8) | payload[5]
    an_count = (payload[6] << 8) | payload[7]
    if an_count == 0:
        return results

    def read_name(pos: int) -> tuple[str, int]:
        """Decode a DNS name (with compression pointers). Returns (name, next_pos)."""
        labels: list[str] = []
        jumped = False
        jump_return = 0
        while pos < len(payload):
            length = payload[pos]
            if length == 0:
                pos += 1
                break
            if (length & 0xC0) == 0xC0:           # compression pointer
                if not jumped:
                    jump_return = pos + 2
                ptr = ((length & 0x3F) << 8) | payload[pos + 1]
                pos = ptr
                jumped = True
            else:
                pos += 1
                labels.append(payload[pos: pos + length].decode(errors="replace"))
                pos += length
        if jumped:
            pos = jump_return
        return ".".join(labels), pos

    pos = 12
    # Skip question section
    for _ in range(qd_count):
        _, pos = read_name(pos)
        pos += 4                        # QTYPE + QCLASS

    # Collect the first QNAME as the canonical query name
    query_name = ""
    if pos > 12:
        # Re-read the first question name from offset 12
        query_name, _ = read_name(12)

    # Parse answer section
    last_cname = query_name
    for _ in range(an_count):
        if pos + 10 > len(payload):
            break
        name, pos = read_name(pos)
        if pos + 10 > len(payload):
            break
        rtype    = (payload[pos]     << 8) | payload[pos + 1]
        pos     += 8                    # TYPE(2) + CLASS(2) + TTL(4)
        rdlength = (payload[pos] << 8) | payload[pos + 1]
        pos     += 2

        if rtype == 5:                  # CNAME — track alias chain
            cname, _ = read_name(pos)
            last_cname = cname or name
        elif rtype == 1 and rdlength == 4:  # A record
            ip_str = ".".join(str(b) for b in payload[pos: pos + 4])
            # Use the original query name (most human-readable)
            results.append((query_name or name, ip_str))

        pos += rdlength

    return results


def _dns_sniffer() -> None:
    """Layer 2 — Background thread that sniffs UDP port-53 DNS responses.

    Captures raw IP/UDP packets, filters for src_port==53 (DNS responses),
    parses A records, and populates _IP_HOST so NET_TCP events can show
    the hostname the process actually resolved before connecting.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        sock.settimeout(1.0)
    except OSError as exc:
        print(f"[!] DNS sniffer unavailable: {exc}")
        return

    while True:
        try:
            pkt, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except Exception:
            continue

        # Parse IP header to find IHL (length in 32-bit words) and src port
        if len(pkt) < 20:
            continue
        ihl = (pkt[0] & 0x0F) * 4
        if len(pkt) < ihl + 8:
            continue

        src_port = (pkt[ihl] << 8) | pkt[ihl + 1]
        if src_port != 53:             # only DNS responses
            continue

        dns_payload = pkt[ihl + 8:]    # skip IP + UDP headers
        try:
            pairs = _parse_dns_response(dns_payload)
        except Exception:
            continue

        now = time.time()
        with _IP_HOST_LOCK:
            for hostname, ip in pairs:
                if hostname and ip:
                    # DNS sniffer wins over pending reverse-DNS results
                    _IP_HOST[ip] = hostname
            for hostname in {h for h, _ in pairs if h}:
                entry = _DNS_LOG.get(hostname)
                if entry is None:
                    if len(_DNS_LOG) >= _DNS_LOG_MAX:
                        oldest = min(_DNS_LOG, key=lambda k: _DNS_LOG[k]["last"])
                        del _DNS_LOG[oldest]
                    entry = _DNS_LOG[hostname] = {"ips": set(), "count": 0, "first": now, "last": now}
                entry["count"] += 1
                entry["last"] = now
                entry["ips"].update(ip for h, ip in pairs if h == hostname and ip)


# ─────────────────────────────────────────
#  ATTACH KPROBES
# ─────────────────────────────────────────

attached = {}

# ── EXEC ──
# Attach kretprobe so trace_exec fires AFTER exec completes:
# comm and argv are accurate and reflect the new binary.
# Fall back to kprobe if kretprobe fails.
sym = find_symbol(["bprm_execve", "do_execveat_common"])
if sym:
    _exec_attached = False
    try:
        b.attach_kretprobe(event=sym, fn_name="trace_exec")
        attached["EXEC"] = f"{sym} (kretprobe, post-exec)"
        _exec_attached = True
        print(f"[+] EXEC    → {sym} (kretprobe, post-exec)")
    except Exception as _e:
        print(f"[!] EXEC kretprobe unavailable ({_e}), trying kprobe…")

    if not _exec_attached:
        try:
            b.attach_kprobe(event=sym, fn_name="trace_exec")
            attached["EXEC"] = f"{sym} (kprobe, pre-exec)"
            print(f"[+] EXEC    → {sym} (kprobe — pre-exec fallback)")
        except Exception as _e:
            print(f"[-] EXEC attach failed: {_e}")
else:
    print("[-] EXEC    → not found")


# ── FORK ──
sym = find_symbol(["kernel_clone", "_do_fork", "do_fork"])
if sym:
    b.attach_kprobe(event=sym, fn_name="trace_fork")
    attached["FORK"] = sym
    print(f"[+] FORK    → {sym}")
else:
    print("[-] FORK    → not found")

# ── EXIT ──
if symbol_exists("do_exit"):
    b.attach_kprobe(event="do_exit", fn_name="trace_exit")
    attached["EXIT"] = "do_exit"
    print("[+] EXIT    → do_exit")
else:
    print("[-] EXIT    → not found")

# ── OPEN ──
sym = find_symbol(["do_sys_openat2", "do_sys_open"])
if sym:
    b.attach_kprobe(event=sym, fn_name="trace_open")
    attached["OPEN"] = sym
    print(f"[+] OPEN    → {sym}")
else:
    print("[-] OPEN    → not found")

# ── NET TCP ──
if symbol_exists("tcp_v4_connect"):
    b.attach_kprobe(event="tcp_v4_connect", fn_name="trace_tcp_connect")
    attached["NET_TCP"] = "tcp_v4_connect"
    print("[+] NET_TCP → tcp_v4_connect")
else:
    print("[-] NET_TCP → tcp_v4_connect not found")

# ── PACKET TELEMETRY (TX / RX) ──
# net_monitor.c uses TRACEPOINT_PROBE(net, ...), which BCC attaches
# automatically when BPF() is constructed.  Here we only verify it did.
_tp_attached = []
for _tp, _label in ((b"net:net_dev_xmit", "TX"), (b"net:netif_receive_skb", "RX")):
    if _tp in b.tracepoint_fds:
        _tp_attached.append(f"{_tp.decode()} ({_label})")
    else:
        print(f"[!] PKT_{_label} tracepoint {_tp.decode()} not attached")

if _tp_attached:
    attached["PKT"] = ", ".join(_tp_attached)
    print(f"[+] PKT     → {attached['PKT']}")
else:
    print("[-] PKT     → no packet tracepoints attached")

# ── KEY (temporarily disabled) ──
# if symbol_exists("tty_audit_add_data"):
#     b.attach_kprobe(event="tty_audit_add_data", fn_name="trace_keys")
#     attached["KEY"] = "tty_audit_add_data"
#     print("[+] KEY     → tty_audit_add_data")
# else:
#     print("[-] KEY     → tty_audit_add_data not found")


# ─────────────────────────────────────────
#  CTYPES STRUCTS
#  Must mirror the C structs in common.h
#  exactly (field order, sizes, alignment).
#
#  Constants from common.h:
#    ARGV_BUF_SZ  = 256
#    FNAME_BUF_SZ = 256
#    TASK_COMM_LEN = 16
# ─────────────────────────────────────────

ARGV_BUF_SZ  = 256
FNAME_BUF_SZ = 256
TASK_COMM_LEN = 16


class Event(ctypes.Structure):
    """Mirrors struct event in common.h (EXEC / FORK / EXIT / OPEN)."""
    _fields_ = [
        ("pid",        ctypes.c_uint32),
        ("ppid",       ctypes.c_uint32),
        ("cgroup_id",  ctypes.c_uint64),
        ("comm",       ctypes.c_char * TASK_COMM_LEN),
        ("type",       ctypes.c_char * 16),
        ("filename",   ctypes.c_char * FNAME_BUF_SZ),
        # c_ubyte, not c_char: ctypes truncates c_char arrays at the first NUL,
        # and argv is NUL-separated, so c_char would only ever yield argv[0].
        ("argv",       ctypes.c_ubyte * ARGV_BUF_SZ),
        ("open_flags", ctypes.c_uint32),  # O_WRONLY/O_RDWR/O_CREAT (OPEN only)
        ("_pad2",      ctypes.c_uint32),  # alignment pad
        ("ts_ns",      ctypes.c_uint64),  # bpf_ktime_get_ns() at capture
    ]


# Open-flag constants (Linux/x86-64) — used by print_process_event
O_ACCMODE = 0x3
O_RDONLY  = 0x0
O_WRONLY  = 0x1
O_RDWR    = 0x2
O_CREAT   = 0x40
O_TRUNC   = 0x200


class NetEvent(ctypes.Structure):
    """Mirrors struct net_event in common.h.

    Field order matches C struct exactly (cgroup_id first to avoid
    compiler-inserted 4-byte padding after pid u32).
    """
    _fields_ = [
        ("cgroup_id", ctypes.c_uint64),   # 8 bytes — first, no padding
        ("pid",       ctypes.c_uint32),
        ("daddr",     ctypes.c_uint32),   # destination IPv4, host-byte-order
        ("dport",     ctypes.c_uint16),   # destination port, host-byte-order
        ("_pad",      ctypes.c_uint8 * 2),# explicit pad to align comm
        ("comm",      ctypes.c_char * TASK_COMM_LEN),
        ("type",      ctypes.c_char * 16),
        ("_pad2",     ctypes.c_uint32),
        ("ts_ns",     ctypes.c_uint64),   # bpf_ktime_get_ns() at capture
    ]


class PktEvent(ctypes.Structure):
    """Mirrors struct pkt_event in common.h.

    Carries per-packet telemetry: 5-tuple, direction, byte count, timestamp.
    dir=0 → outbound (TX),  dir=1 → inbound (RX).
    """
    _fields_ = [
        ("ts_ns",   ctypes.c_uint64),
        ("saddr",   ctypes.c_uint32),   # source IPv4, host-byte-order
        ("daddr",   ctypes.c_uint32),   # dest IPv4
        ("sport",   ctypes.c_uint16),
        ("dport",   ctypes.c_uint16),
        ("proto",   ctypes.c_uint8),    # 6=TCP, 17=UDP
        ("dir",     ctypes.c_uint8),    # 0=TX, 1=RX
        ("_pad",    ctypes.c_uint8 * 2),
        ("pkt_len", ctypes.c_uint32),
    ]


class KeyEvent(ctypes.Structure):
    """Mirrors struct key_event in common.h."""
    _fields_ = [
        ("pid",       ctypes.c_uint32),
        ("cgroup_id", ctypes.c_uint64),
        ("comm",      ctypes.c_char * TASK_COMM_LEN),
        ("buf",       ctypes.c_char * 64),
        ("count",     ctypes.c_uint32),
    ]


# ─────────────────────────────────────────
#  NETWORK TELEMETRY AGGREGATION
# ─────────────────────────────────────────

# Private addresses (RFC 1918 + loopback) — used for direction labelling
_PRIVATE_NETS = [
    (0xC0A80000, 0xFFFF0000),  # 192.168.0.0/16
    (0xAC100000, 0xFFF00000),  # 172.16.0.0/12
    (0x0A000000, 0xFF000000),  # 10.0.0.0/8
    (0x7F000000, 0xFF000000),  # 127.0.0.0/8
]


def _is_private(ip_int: int) -> bool:
    return any((ip_int & mask) == net for net, mask in _PRIVATE_NETS)


def _ip_str(ip_int: int) -> str:
    """Convert a host-byte-order u32 to dotted-quad string."""
    return socket.inet_ntoa(struct.pack("!I", ip_int))


def _humanize_bytes(n: float) -> str:
    """Format byte count as human-readable string."""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


PROTO_NAME = {6: "TCP", 17: "UDP"}
PORT_LABELS = {
    80: "HTTP", 443: "HTTPS", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    8888: "Jupyter", 6443: "K8s-API", 2379: "etcd",
}


class _FlowStats:
    """Per-flow counters updated in-place."""
    __slots__ = ("packets", "bytes", "last_ts", "proto", "dir")

    def __init__(self, proto: int, direction: int):
        self.packets  = 0
        self.bytes    = 0
        self.last_ts  = 0
        self.proto    = proto
        self.dir      = direction  # 0=out, 1=in


class NetTelemetry:
    """Thread-safe aggregator for packet-level network telemetry.

    Updated from the pkt_events perf buffer callback on every packet.
    The stats reporter thread reads snapshots every REPORT_INTERVAL_S.
    """

    REPORT_INTERVAL_S = 5
    TOP_N = 5

    def __init__(self):
        self._lock = threading.Lock()
        self._reset_window()
        # Lifetime stats (never reset)
        self._unique_flows: set = set()
        self._conn_freq: Counter = Counter()  # 5-tuple → # connects
        self.total = {"pkts_in": 0, "pkts_out": 0, "bytes_in": 0, "bytes_out": 0}

    # ── internal ──────────────────────────────────────────────────

    def _reset_window(self):
        """Reset per-window accumulators (called at start of each interval)."""
        self.pkts_in      = 0
        self.pkts_out     = 0
        self.bytes_in     = 0
        self.bytes_out    = 0
        self.proto_pkts   = defaultdict(int)  # proto → packets
        self.src_ip_ctr   = Counter()
        self.dst_ip_ctr   = Counter()
        self.dst_port_ctr = Counter()
        # active flows: 5-tuple → _FlowStats (kept across resets)
        if not hasattr(self, "_flows"):
            self._flows: dict = {}

    # ── public API (called from pkt callback, any thread) ──────────

    def record(self, ev: PktEvent):
        saddr = ev.saddr
        daddr = ev.daddr
        sport = ev.sport
        dport = ev.dport
        proto = ev.proto
        direction = ev.dir   # 0=TX, 1=RX
        pkt_len = ev.pkt_len
        ts = ev.ts_ns

        flow_key = (saddr, daddr, sport, dport, proto)

        with self._lock:
            if direction == 0:   # outbound
                self.pkts_out  += 1
                self.bytes_out += pkt_len
            else:                # inbound
                self.pkts_in   += 1
                self.bytes_in  += pkt_len

            self.proto_pkts[proto] += 1
            if direction == 0:
                self.total["pkts_out"] += 1
                self.total["bytes_out"] += pkt_len
            else:
                self.total["pkts_in"] += 1
                self.total["bytes_in"] += pkt_len

            src_str = _ip_str(saddr)
            dst_str = _ip_str(daddr)
            self.src_ip_ctr[src_str]      += 1
            self.dst_ip_ctr[dst_str]      += 1
            # remote service port: dport going out, sport coming back in
            self.dst_port_ctr[dport if direction == 0 else sport] += 1

            # Flow table
            if flow_key not in self._flows:
                self._flows[flow_key] = _FlowStats(proto, direction)
                self._unique_flows.add(flow_key)
            fs = self._flows[flow_key]
            fs.packets += 1
            fs.bytes   += pkt_len
            fs.last_ts  = ts

    def record_connect(self, daddr: int, dport: int):
        """Called by the NET_TCP connect event handler to track connection frequency."""
        key = (_ip_str(daddr), dport)
        with self._lock:
            self._conn_freq[key] += 1

    # ── snapshot for reporting ─────────────────────────────────────

    def snapshot(self) -> dict:
        """Return a copy of current window stats and reset window counters."""
        with self._lock:
            # Prune stale flows (last packet > 60 s ago)
            now = time.monotonic_ns()
            stale_threshold = 60 * 10**9
            stale = [
                k for k, fs in self._flows.items()
                if (now - fs.last_ts) > stale_threshold
            ]
            for k in stale:
                del self._flows[k]

            snap = {
                "pkts_in":      self.pkts_in,
                "pkts_out":     self.pkts_out,
                "bytes_in":     self.bytes_in,
                "bytes_out":    self.bytes_out,
                "active_flows": len(self._flows),
                "unique_flows": len(self._unique_flows),
                "tcp_flows":    sum(1 for fs in self._flows.values() if fs.proto == 6),
                "udp_flows":    sum(1 for fs in self._flows.values() if fs.proto == 17),
                "top_src_ips":  self.src_ip_ctr.most_common(self.TOP_N * 2),
                "top_dst_ips":  self.dst_ip_ctr.most_common(self.TOP_N * 2),
                "top_dst_ports":self.dst_port_ctr.most_common(self.TOP_N * 2),
                "top_conn":     self._conn_freq.most_common(self.TOP_N),
                "window_s":     self.REPORT_INTERVAL_S,
                "proto_pkts":   {PROTO_NAME.get(k, str(k)): v for k, v in self.proto_pkts.items()},
                "total":        dict(self.total),
                "flows": [
                    {
                        "src": _ip_str(k[0]), "dst": _ip_str(k[1]),
                        "sport": k[2], "dport": k[3],
                        "proto": PROTO_NAME.get(fs.proto, str(fs.proto)),
                        "dir": "out" if fs.dir == 0 else "in",
                        "packets": fs.packets, "bytes": fs.bytes,
                        "idle_s": round((now - fs.last_ts) / 1e9, 1),
                    }
                    for k, fs in sorted(self._flows.items(), key=lambda kv: -kv[1].bytes)[:100]
                ],
            }
            self._reset_window()
        return snap


# Singleton aggregator — created once the BPF program is loaded
_net_telemetry: "NetTelemetry | None" = None


def print_pkt_event(cpu, data, size):
    """perf buffer callback for pkt_events — feeds the NetTelemetry aggregator."""
    global _net_telemetry
    perf_metrics.count_received("pkt_events")
    if _net_telemetry is None:
        return
    ev = ctypes.cast(data, ctypes.POINTER(PktEvent)).contents
    _net_telemetry.record(ev)


NET_STATS_PATH = os.environ.get(
    "NET_STATS",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "net_stats.json"),
)
_NET_HISTORY: deque = deque(maxlen=720)   # 1 h of 5 s windows


def _write_net_stats(s: dict) -> None:
    """Persist the latest telemetry window for the dashboard (atomic replace)."""
    now = time.time()
    _NET_HISTORY.append({
        "t": round(now, 1),
        "pkts_in": s["pkts_in"], "pkts_out": s["pkts_out"],
        "bytes_in": s["bytes_in"], "bytes_out": s["bytes_out"],
    })
    with _IP_HOST_LOCK:
        hosts = {ip: h for ip, h in _IP_HOST.items() if h}
        dns = [
            {"domain": d, "ips": sorted(e["ips"]), "count": e["count"],
             "first": round(e["first"], 1), "last": round(e["last"], 1)}
            for d, e in _DNS_LOG.items()
        ]
    out = {
        "pid": os.getpid(),
        "written": now,
        "window_s": s["window_s"],
        "window": {k: s[k] for k in ("pkts_in", "pkts_out", "bytes_in", "bytes_out")},
        "total": s["total"],
        "active_flows": s["active_flows"],
        "unique_flows": s["unique_flows"],
        "tcp_flows": s["tcp_flows"],
        "udp_flows": s["udp_flows"],
        "proto_pkts": s["proto_pkts"],
        "top_dst_ips": [{"ip": ip, "host": hosts.get(ip, ""), "packets": n} for ip, n in s["top_dst_ips"]],
        "top_src_ips": [{"ip": ip, "host": hosts.get(ip, ""), "packets": n} for ip, n in s["top_src_ips"]],
        "top_dst_ports": [{"port": p, "service": PORT_LABELS.get(p, ""), "packets": n} for p, n in s["top_dst_ports"]],
        "flows": [dict(f, src_host=hosts.get(f["src"], ""), dst_host=hosts.get(f["dst"], "")) for f in s["flows"]],
        "dns": sorted(dns, key=lambda d: -d["last"]),
        "history": list(_NET_HISTORY),
    }
    tmp = NET_STATS_PATH + ".tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(out, fh)
        file_owner.give_back(tmp)
        os.replace(tmp, NET_STATS_PATH)
    except OSError:
        pass


def _flow_stats_reporter(telemetry: NetTelemetry):
    """Background thread: every REPORT_INTERVAL_S seconds print a telemetry table."""
    interval = NetTelemetry.REPORT_INTERVAL_S
    W = 66
    CYAN  = C["NET_TCP"]
    BOLD  = C["BOLD"]
    RESET = C["RESET"]
    DIM   = C["DIM"]
    GRAY  = C["CGRAY"]

    while True:
        time.sleep(interval)
        s = telemetry.snapshot()
        _write_net_stats(s)

        total_pkts  = s["pkts_in"] + s["pkts_out"]
        total_bytes = s["bytes_in"] + s["bytes_out"]

        # Rate in bytes/s over the window
        rate_in  = s["bytes_in"]  / interval
        rate_out = s["bytes_out"] / interval

        lines = []
        lines.append(f"\n{CYAN}{'═' * W}{RESET}")
        lines.append(
            f"{CYAN}{BOLD}  Network Telemetry  "
            f"{DIM}(last {interval}s  —  {datetime.now().strftime('%H:%M:%S')})"
            f"{RESET}"
        )
        lines.append(f"{CYAN}{'─' * W}{RESET}")

        lines.append(
            f"  Packets     : {BOLD}{s['pkts_in']:>7,}{RESET} in  /  "
            f"{BOLD}{s['pkts_out']:>7,}{RESET} out  "
            f"{GRAY}(total {total_pkts:,}){RESET}"
        )
        lines.append(
            f"  Bytes       : {BOLD}{_humanize_bytes(s['bytes_in']):>10}{RESET} in  /  "
            f"{BOLD}{_humanize_bytes(s['bytes_out']):>10}{RESET} out  "
            f"{GRAY}(total {_humanize_bytes(total_bytes)}){RESET}"
        )
        lines.append(
            f"  Rate        : {BOLD}{_humanize_bytes(int(rate_in))}/s{RESET} ↓   "
            f"{BOLD}{_humanize_bytes(int(rate_out))}/s{RESET} ↑"
        )
        lines.append(
            f"  Active flows: {BOLD}{s['active_flows']}{RESET}   "
            f"Unique flows: {BOLD}{s['unique_flows']}{RESET} (lifetime)"
        )
        lines.append(
            f"  TCP flows   : {BOLD}{s['tcp_flows']}{RESET}   "
            f"UDP flows: {BOLD}{s['udp_flows']}{RESET}"
        )

        def _port_label(p: int) -> str:
            name = PORT_LABELS.get(p, "")
            return f"{p}/{name}" if name else str(p)

        if s["top_src_ips"]:
            lines.append(f"{CYAN}  {'─' * (W-2)}{RESET}")
            lines.append(f"  {BOLD}Top Source IPs{RESET}")
            for ip, cnt in s["top_src_ips"]:
                host = _IP_HOST.get(ip, "") or ""
                label = f"{ip:<18}" + (f"  ({host})" if host else "")
                lines.append(f"    {label:<40} {cnt:>6} pkts")

        if s["top_dst_ips"]:
            lines.append(f"{CYAN}  {'─' * (W-2)}{RESET}")
            lines.append(f"  {BOLD}Top Destination IPs{RESET}")
            for ip, cnt in s["top_dst_ips"]:
                host = _IP_HOST.get(ip, "") or ""
                label = f"{ip:<18}" + (f"  ({host})" if host else "")
                lines.append(f"    {label:<40} {cnt:>6} pkts")

        if s["top_dst_ports"]:
            lines.append(f"{CYAN}  {'─' * (W-2)}{RESET}")
            lines.append(f"  {BOLD}Top Destination Ports{RESET}")
            for port, cnt in s["top_dst_ports"]:
                lines.append(f"    {_port_label(port):<20} {cnt:>6} pkts")

        if s["top_conn"]:
            lines.append(f"{CYAN}  {'─' * (W-2)}{RESET}")
            lines.append(f"  {BOLD}Connection Frequency (TCP connects){RESET}")
            for (ip, port), cnt in s["top_conn"]:
                host = _IP_HOST.get(ip, "") or ip
                lines.append(f"    {host}:{_port_label(port):<22} {cnt:>4} connects")

        lines.append(f"{CYAN}{'═' * W}{RESET}\n")
        print("\n".join(lines))


# ─────────────────────────────────────────
#  NOISE FILTER
# ─────────────────────────────────────────

IGNORE_COMMS = {
    "kworker", "ksoftirqd", "kthread", "kswapd0",
    "systemd", "systemd-oomd", "systemd-journal",
    "python3", "python",
    "gdbus", "dbus-daemon", "dconf-service",
    "gvfsd", "InputThread", "GUsbEventThread",
    "gmain", "llvmpipe-1", "llvmpipe-0",
    # VS Code internals
    "code", "code-insiders", "node", "electron",
    "ThreadPoolForeg", "pool-gnome-shel",
}

MY_PID = os.getpid()


def is_noise_key(pid: int, comm: str, raw: bytes, count: int) -> bool:
    if pid == MY_PID:
        return True
    if comm in IGNORE_COMMS:
        return True
    if any(comm.startswith(p) for p in
           ("kworker", "kthread", "code", "sudo", "systemd", "python")):
        return True

    has_real = any(
        0x21 <= v <= 0x7e or v in (0x0a, 0x0d, 0x7f, 0x03, 0x09)
        for v in raw[:count]
    )
    return not has_real


# ─────────────────────────────────────────
#  KEYSTROKE DECODER
# ─────────────────────────────────────────

def decode_keystrokes(raw: bytes, count: int) -> str:
    out = ""
    i = 0
    while i < count:
        bv = raw[i]

        if bv == 0x1b:
            i += 1
            seq = ""
            while i < count:
                nb = raw[i]
                i += 1
                seq += chr(nb)
                if 0x40 <= nb <= 0x7e:
                    break
            arrows = {
                "[A": "↑", "[B": "↓", "[C": "→", "[D": "←",
                "[H": "HOME", "[F": "END",
                "[3~": "DEL", "[5~": "PGUP", "[6~": "PGDN",
            }
            out += arrows.get(seq, f"ESC[{seq}]")
            continue

        if   bv in (0x0a, 0x0d): out += "↵"
        elif bv == 0x7f:         out += "⌫"
        elif bv == 0x09:         out += "⇥"
        elif bv == 0x03:         out += "^C"
        elif bv == 0x04:         out += "^D"
        elif bv == 0x0c:         out += "^L"
        elif bv == 0x15:         out += "^U"
        elif bv == 0x17:         out += "^W"
        elif bv == 0x01:         out += "^A"
        elif bv == 0x05:         out += "^E"
        elif 0x20 <= bv <= 0x7e: out += chr(bv)
        else:                    out += f"[{bv:#04x}]"
        i += 1
    return out


# ─────────────────────────────────────────
#  ARGV / FILENAME DECODER
# ─────────────────────────────────────────

def decode_argv(raw: bytes) -> str:
    """
    The argv region uses NUL bytes as argument separators.
    Replace embedded NULs with spaces and strip trailing garbage.
    """
    s = raw.rstrip(b"\x00")
    return s.replace(b"\x00", b" ").decode(errors="replace")


def decode_filename(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode(errors="replace")


# ─────────────────────────────────────────
#  COLORS
# ─────────────────────────────────────────

C = {
    "EXEC":    "\033[92m",   # bright green
    "FORK":    "\033[94m",   # bright blue
    "EXIT":    "\033[91m",   # bright red
    "OPEN":    "\033[93m",   # bright yellow
    "NET_TCP": "\033[96m",   # bright cyan
    "KEY":     "\033[95m",   # bright magenta
    "RESET":   "\033[0m",
    "DIM":     "\033[2m",
    "BOLD":    "\033[1m",
    "CGRAY":   "\033[90m",   # dark gray — for cgroup_id
}


def timestamp() -> str:
    return datetime.now().strftime("%H:%M:%S")


def fmt_cgroup(cgroup_id: int) -> str:
    """Short representation of cgroup id — show last 6 hex digits."""
    return f"cg={cgroup_id & 0xFFFFFF:06x}"


# ─────────────────────────────────────────
#  CALLBACKS
# ─────────────────────────────────────────

def print_process_event(cpu, data, size):
    """Handle events from the `events` perf buffer (EXEC/FORK/EXIT/OPEN)."""
    t_recv = perf_metrics.now_ns()
    ev    = ctypes.cast(data, ctypes.POINTER(Event)).contents
    perf_metrics.count_received("events")
    perf_metrics.record("capture_to_recv", t_recv - ev.ts_ns)
    etype = ev.type.decode(errors="replace").rstrip("\x00")
    comm  = ev.comm.decode(errors="replace").rstrip("\x00")
    color = C.get(etype, "")

    # ── Step 2: resolve container identity ───────────────────────
    container_id = container_map.get_container(ev.cgroup_id)

    ppid_str = f"PPID={ev.ppid:<6}" if ev.ppid != 0 else " " * 11

    # Container label: show only when inside a container
    ctr_label = f" CTR={container_id}" if container_id != "host" else ""

    line = (
        f"{C['DIM']}{timestamp()}{C['RESET']} "
        f"{color}{C['BOLD']}[{etype:<7}]{C['RESET']} "
        f"PID={ev.pid:<6} {ppid_str} "
        f"{C['CGRAY']}{fmt_cgroup(ev.cgroup_id)}{ctr_label}{C['RESET']} "
        f"COMM={comm}"
    )

    # Decode enriched fields
    argv  = ""
    fname = ""
    open_flags_val = 0
    if etype == "EXEC":
        argv = decode_argv(bytes(ev.argv))
        fname = decode_filename(bytes(ev.filename))
        if not fname and argv:
            fname = argv.split()[0]
        if argv:
            line += f"  ARGV={argv!r}"
        if fname:
            line += f"  FILE={fname!r}"
    elif etype == "OPEN":
        fname = decode_filename(bytes(ev.filename))
        open_flags_val = ev.open_flags
        if fname:
            acc = open_flags_val & O_ACCMODE
            mode_str = {O_RDONLY: "r", O_WRONLY: "w", O_RDWR: "rw"}.get(acc, "?")
            creat = "+creat" if (open_flags_val & O_CREAT) else ""
            line += f"  FILE={fname!r} [{mode_str}{creat}]"

    print(line)

    # ── Step 3: build dict, persist to SQLite, push to window ────
    event = event_store.build_process_event(
        ev_type      = etype,
        pid          = ev.pid,
        ppid         = ev.ppid,
        comm         = comm,
        container_id = container_id,
        cgroup_id    = ev.cgroup_id,
        filename     = fname,
        argv         = argv,
        open_flags   = open_flags_val,
    )
    event["ts_kernel_ns"] = ev.ts_ns   # kept in the rolling window for e2e latency
    event_store.persist(event)
    t_stored = perf_metrics.now_ns()
    perf_metrics.record("recv_to_stored",    t_stored - t_recv)
    perf_metrics.record("capture_to_stored", t_stored - ev.ts_ns)

    # ── Step 4: triage on EXEC and OPEN ─────────────────────────
    if etype == "EXEC":
        window = event_store.get_window(ev.pid)
        llm_triage.submit(ev.pid, window)
        if ev.ppid > 1:
            ppid_window = event_store.get_ppid_window(ev.ppid)
            ppid_exec_count = sum(1 for e in ppid_window if e.get("event_type") == "EXEC")
            if ppid_exec_count >= 15:
                llm_triage.submit(ev.ppid, ppid_window)
    elif etype == "OPEN":
        window = event_store.get_window(ev.pid)
        open_count = sum(1 for e in window if e.get("event_type") == "OPEN")
        ppid_window = event_store.get_ppid_window(ev.ppid) if ev.ppid > 1 else []
        ppid_open_count = sum(1 for e in ppid_window if e.get("event_type") == "OPEN")

        # Trigger on ransomware pattern (many opens in process or across parent loop)
        # OR on sensitive file access
        if (
            open_count >= 35
            or ppid_open_count >= 35
            or (fname and llm_triage.is_sensitive_access(fname, comm))
        ):
            target_pid = ev.ppid if (ppid_open_count >= 35 and open_count < 35) else ev.pid
            target_win = ppid_window if (ppid_open_count >= 35 and open_count < 35) else window
            llm_triage.submit(target_pid, target_win)


def print_net_event(cpu, data, size):
    """Handle events from the `net_events` perf buffer (NET_TCP)."""
    t_recv = perf_metrics.now_ns()
    ev   = ctypes.cast(data, ctypes.POINTER(NetEvent)).contents
    perf_metrics.count_received("net_events")
    perf_metrics.record("capture_to_recv", t_recv - ev.ts_ns)
    comm = ev.comm.decode(errors="replace").rstrip("\x00")

    # ── Step 2: resolve container identity ───────────────────────
    container_id = container_map.get_container(ev.cgroup_id)

    # Convert 32-bit host-byte-order int → dotted quad
    try:
        daddr_str = socket.inet_ntoa(struct.pack("!I", ev.daddr))
    except Exception:
        daddr_str = f"0x{ev.daddr:08x}"

    # Port label — show well-known service names for readability
    port = ev.dport
    port_label = {
        80:   "HTTP",
        443:  "HTTPS",
        8080: "HTTP-ALT",
        8443: "HTTPS-ALT",
        21:   "FTP",
        22:   "SSH",
        25:   "SMTP",
        53:   "DNS",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        27017:"MongoDB",
    }.get(port, str(port))

    # Read full argv from /proc to surface URLs, hostnames, flags, etc.
    cmdline = get_cmdline(ev.pid)

    # ── Hostname resolution (3-layer) ────────────────────────────────
    # Layer 1: extract from ARGV (instant, works for curl/wget/scripts)
    hostname = _hostname_from_argv(cmdline) if cmdline else ""
    url_token = hostname  # non-empty only when we got it from a URL in ARGV
    # Layer 2/3: look up DNS cache / schedule async reverse-DNS
    if not hostname:
        hostname = resolve_hostname(daddr_str)
    # ─────────────────────────────────────────────────────────────────

    # ── Smart ARGV trimming ──────────────────────────────────────────
    argv_display = ""
    if cmdline:
        if url_token:
            argv_display = url_token
        elif "--type=" in cmdline or "--utility-sub-type=" in cmdline:
            binary = cmdline.split()[0] if cmdline else ""
            argv_display = f"{binary} [+flags]"
        else:
            argv_display = cmdline if len(cmdline) <= 120 else cmdline[:117] + "…"
    # ─────────────────────────────────────────────────────────────────

    # Container label
    ctr_label = f" CTR={container_id}" if container_id != "host" else ""

    line = (
        f"{C['DIM']}{timestamp()}{C['RESET']} "
        f"{C['NET_TCP']}{C['BOLD']}[NET_TCP]{C['RESET']} "
        f"PID={ev.pid:<6} {'':11} "
        f"{C['CGRAY']}{fmt_cgroup(ev.cgroup_id)}{ctr_label}{C['RESET']} "
        f"COMM={comm:<20} "
        f"DST={daddr_str}:{port_label}"
    )

    if hostname:
        line += f"  HOST={hostname}"
    if argv_display:
        line += f"  ARGV={argv_display!r}"
    elif cmdline:
        line += f"  ARGV={cmdline!r}"

    # Feed connection-frequency counter in the telemetry aggregator
    global _net_telemetry
    if _net_telemetry is not None:
        _net_telemetry.record_connect(ev.daddr, ev.dport)

    print(line)

    # ── Step 3: build dict, persist to SQLite, push to window ────
    event = event_store.build_net_event(
        pid          = ev.pid,
        comm         = comm,
        container_id = container_id,
        cgroup_id    = ev.cgroup_id,
        dst_ip       = daddr_str,
        dst_port     = port,
        hostname     = hostname,
        # full command line (capped): the terminal shows argv_display, but the
        # store keeps URLs and flags for the dashboard and LLM triage
        argv         = (cmdline or argv_display or "")[:1024],
    )
    event["ts_kernel_ns"] = ev.ts_ns
    event_store.persist(event)
    t_stored = perf_metrics.now_ns()
    perf_metrics.record("recv_to_stored",    t_stored - t_recv)
    perf_metrics.record("capture_to_stored", t_stored - ev.ts_ns)

    # ── Step 4: triage on every NET_TCP event ────────────────────
    window = event_store.get_window(ev.pid)
    llm_triage.submit(ev.pid, window)


def print_key_event(cpu, data, size):
    """Handle events from the `key_events` perf buffer (KEY)."""
    ev   = ctypes.cast(data, ctypes.POINTER(KeyEvent)).contents
    comm = ev.comm.decode(errors="replace").rstrip("\x00")
    raw  = bytes(ev.buf[:ev.count])

    if is_noise_key(ev.pid, comm, raw, ev.count):
        return

    keys = decode_keystrokes(raw, ev.count)
    if not keys:
        return

    print(
        f"{C['DIM']}{timestamp()}{C['RESET']} "
        f"{C['KEY']}{C['BOLD']}[KEY    ]{C['RESET']} "
        f"PID={ev.pid:<6} {'':11} "
        f"{C['CGRAY']}{fmt_cgroup(ev.cgroup_id)}{C['RESET']} "
        f"COMM={comm:<20} INPUT={keys!r}"
    )


# ─────────────────────────────────────────
#  REGISTER PERF BUFFERS
# ─────────────────────────────────────────

# events: 512 pages = 2 MiB/CPU ≈ 3,600 events/CPU of burst headroom (576 B each)
PERF_PAGES = {"events": 512, "net_events": 256, "pkt_events": 1024}

# Wake userspace once per N events instead of on every event.  Each wakeup
# is an IPI; measured in this VirtualBox guest, perf_submit costs ~430 µs/event
# with wakeup=1 vs ~3.4 µs with wakeup=64.  The main loop calls
# perf_buffer_consume() after every poll timeout, so a partial batch waits at
# most POLL_TIMEOUT_MS (negligible next to the multi-second LLM verdict).
PERF_WAKEUP = {"events": 64, "net_events": 16, "pkt_events": 64}
POLL_TIMEOUT_MS = 50


def _lost_cb(name):
    """Kernel dropped events because the ring buffer was full (userspace too slow)."""
    def cb(lost):
        perf_metrics.record_lost(name, lost)
    return cb


b["events"].open_perf_buffer(print_process_event, page_cnt=PERF_PAGES["events"],
                             lost_cb=_lost_cb("events"),
                             wakeup_events=PERF_WAKEUP["events"])
b["net_events"].open_perf_buffer(print_net_event,     page_cnt=PERF_PAGES["net_events"],
                                 lost_cb=_lost_cb("net_events"),
                                 wakeup_events=PERF_WAKEUP["net_events"])
b["pkt_events"].open_perf_buffer(print_pkt_event,     page_cnt=PERF_PAGES["pkt_events"],
                                 lost_cb=_lost_cb("pkt_events"),
                                 wakeup_events=PERF_WAKEUP["pkt_events"])
# b["key_events"].open_perf_buffer(print_key_event,     page_cnt=64)  # temporarily disabled


# ─────────────────────────────────────────
#  START BACKGROUND THREADS
# ─────────────────────────────────────────

_sniffer_thread = threading.Thread(
    target=_dns_sniffer, daemon=True, name="dns-sniffer"
)
_sniffer_thread.start()
print("[+] DNS sniffer started (port-53 UDP → hostname cache)")

# ── Start NetTelemetry aggregator + reporter ──
_net_telemetry = NetTelemetry()
_reporter_thread = threading.Thread(
    target=_flow_stats_reporter,
    args=(_net_telemetry,),
    daemon=True,
    name="net-telemetry-reporter",
)
_reporter_thread.start()
print(f"[+] Net telemetry reporter started (every {NetTelemetry.REPORT_INTERVAL_S}s)")

# ── Step 8: overhead / latency accounting ──
perf_metrics.start(PERF_PAGES, b.funcs)
print(f"[+] Overhead metrics → {os.path.abspath(perf_metrics.SNAPSHOT_PATH)} "
      f"(every {perf_metrics.SNAPSHOT_INTERVAL_S}s)")


# ─────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────

W = 66
print("\n" + "═" * W)
print(f"  {C['BOLD']}eBPF System Monitor{C['RESET']}  —  process · file · network · keys")
print("═" * W)
print(f"  Kernel  : {subprocess.getoutput('uname -r')}")
print(f"  Hooked  : {', '.join(attached.keys())}")
print(
    f"  {C['EXEC']}EXEC{C['RESET']}  {C['FORK']}FORK{C['RESET']}  "
    f"{C['EXIT']}EXIT{C['RESET']}  {C['OPEN']}OPEN{C['RESET']}  "
    f"{C['NET_TCP']}NET_TCP{C['RESET']}  {C['KEY']}KEY{C['RESET']}"
)
print(f"  Ctrl+C to stop")
print("═" * W)
print(f"\n  \033[93m⚠  KEY events: type in GNOME Terminal, not VS Code\033[0m\n")


# ─────────────────────────────────────────
#  MAIN LOOP
# ─────────────────────────────────────────

# Ctrl+C / SIGTERM only set a flag.  Raising KeyboardInterrupt does not work
# here: it usually fires inside a perf-buffer callback, where ctypes prints
# "Exception ignored on calling ctypes callback" and keeps going.
_stop = threading.Event()
signal.signal(signal.SIGINT,  lambda *_: _stop.set())
signal.signal(signal.SIGTERM, lambda *_: _stop.set())

while not _stop.is_set():
    b.perf_buffer_poll(timeout=POLL_TIMEOUT_MS)
    b.perf_buffer_consume()          # drain partial batches (see PERF_WAKEUP)
    event_store.flush()

print(f"\n{C['DIM']}[*] Stopping…{C['RESET']}")
event_store.flush()
_RDNS_POOL.shutdown(wait=False, cancel_futures=True)
perf_metrics.write_snapshot()
sys.exit(0)