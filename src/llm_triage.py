"""
llm_triage.py  --  Step 4: Two-stage threat triage pipeline
===========================================================

Stage 1 -- Weighted Scorer  (local, < 1 ms, runs on EVERY submitted window)
    Extracts ~12 features from the rolling event window and computes a
    suspicion score 0-100.  Windows below SCORE_THRESHOLD are silently
    discarded -- zero LLM cost, zero latency impact on the BPF loop.

Stage 2 -- Unsloth Fine-Tuned LLM  (only for flagged windows, score >= threshold)
    The flagged window + local score + triggered reasons are sent as
    a compact JSON prompt to the fine-tuned Llama-3.2-1B-Instruct model
    served via an OpenAI-compatible endpoint (Unsloth).  The model returns:
        threat_score  int   (0-100, independent re-score)
        category      str   (e.g. reverse_shell, ransomware, ...)
        explanation   str   (<=120 words, plain-English for SOC analyst)
    Latency (ms) and token counts are written to triage.jsonl for the
    paper's overhead section.

Public API
----------
    llm_triage.start()             # call once at monitor startup
    llm_triage.submit(pid, window) # call after every event_store.persist()

Environment variables  (loaded from <repo>/.env automatically)
---------------------
    UNSLOTH_API_KEY  required for LLM calls (API key for Unsloth endpoint)
    TRIAGE_LOG       override log path (default: <repo>/triage.jsonl)
    See .env.example for all available options.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.request

try:
    from openai import OpenAI as _OpenAI
except ImportError:  # pragma: no cover
    _OpenAI = None  # type: ignore[assignment,misc]
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

try:
    import event_store
    import file_owner
    import perf_metrics
except ImportError:
    from . import event_store, file_owner, perf_metrics

logger = logging.getLogger(__name__)

# ── load .env (stdlib only, no python-dotenv needed) ─────────────────────────
# Looks for <repo_root>/.env  (two directories up from src/)
# Variables already in the real environment take priority.

def _load_dotenv() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env_path  = os.path.join(repo_root, ".env")
    if not os.path.isfile(env_path):
        return
    with open(env_path) as fh:
        for raw_line in fh:
            line = raw_line.strip()
            # skip comments and blank lines
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key   = key.strip()
            value = value.strip()
            # strip inline comments  (e.g.  KEY=val  # comment)
            value = value.split(" #")[0].strip()
            # strip surrounding quotes if present
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            # environment always wins over .env
            if key and key not in os.environ:
                os.environ[key] = value


_load_dotenv()

# ── load rules from rules.json ────────────────────────────────────────────────
# All detection sets and scoring weights live in rules.json so they can be
# updated without touching Python code.

_RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json")

def _load_rules(path: str = _RULES_PATH) -> dict:
    """Load rules.json; fall back to empty defaults on parse error."""
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception as exc:
        logger.error("Failed to load rules from %s: %s — using built-in defaults", path, exc)
        return {}

_R = _load_rules()
_SC = _R.get("scoring", {})   # shorthand for scoring weights

# ── LLM + pipeline tunables ───────────────────────────────────────────────────

SCORE_THRESHOLD = int(os.environ.get(
    "TRIAGE_SCORE_THRESHOLD", _R.get("score_threshold", 40)
))
# ── Unsloth fine-tuned model (OpenAI-compatible endpoint) ────────────────────
UNSLOTH_BASE_URL = os.environ.get(
    "TRIAGE_LLM_URL",
    os.environ.get("UNSLOTH_BASE_URL", "http://192.168.56.1:8888/v1"),
)
UNSLOTH_API_KEY  = os.environ.get(
    "TRIAGE_LLM_KEY",
    os.environ.get("UNSLOTH_API_KEY", "sk-unsloth-19a0b024b41579f11895795629e60e71"),
)
UNSLOTH_MODEL    = os.environ.get(
    "TRIAGE_LLM_MODEL",
    os.environ.get("UNSLOTH_MODEL", "unsloth_Llama-3.2-1B-Instruct__project-ai-ebpf_1792993438"),
)

# ── Backwards-compatibility aliases (formerly Gemini) ────────────────────────
GEMINI_MODEL    = UNSLOTH_MODEL
GEMINI_API_KEY  = UNSLOTH_API_KEY

TRIAGE_LOG      = os.environ.get(
    "TRIAGE_LOG",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "triage.jsonl"),
)
RATE_LIMIT_S    = int(os.environ.get(
    "TRIAGE_RATE_LIMIT_S", _R.get("rate_limit_s", 10)
))
MAX_QUEUE_SIZE  = 100   # drop new items when queue is full

# -- detection sets (loaded from rules.json) ---------------------------------------------

WEBSERVERS             = set(_R.get("webservers",              []))
SHELLS                 = set(_R.get("shells",                  []))
INTERPRETERS           = set(_R.get("interpreters",            []))
NETCAT_TOOLS           = set(_R.get("netcat_tools",            []))
CRYPTOMINERS           = set(_R.get("cryptominers",            []))

# Exact comm names only -- no substring matching (avoids tracker-miner-fs etc.)
SUSPICIOUS_EXACT_COMMS = set(_R.get("suspicious_exact_comms", []))

# Tiered sensitive-file scoring (high=40pts, low=15pts)
SENSITIVE_FILES_HIGH   = set(_R.get("sensitive_files_high",   []))
SENSITIVE_FILES_LOW    = set(_R.get("sensitive_files_low",    []))
SENSITIVE_PFXS_HIGH    = tuple(_R.get("sensitive_prefixes_high", []))
SENSITIVE_PFXS_LOW     = tuple(_R.get("sensitive_prefixes_low",  []))

# Comms that legitimately read sensitive files -- skip file rules for these
SENSITIVE_FILE_ALLOWLIST = set(_R.get("sensitive_file_allowlist_comms", []))

EXEC_TMP_PREFIXES      = tuple(_R.get("exec_from_tmp_prefixes",
                                      ["/tmp/", "/dev/shm/", "/var/tmp/"]))
SUSPICIOUS_PORTS       = set(_R.get("suspicious_ports", []))

_RS_RE = [
    re.compile(p)
    for p in _R.get("reverse_shell_patterns", [])
]

# Open-flag constants (Linux/x86-64)
_O_ACCMODE = 0x3
_O_RDONLY  = 0x0
_O_WRONLY  = 0x1
_O_RDWR    = 0x2
_O_CREAT   = 0x40
_O_TRUNC   = 0x200


def is_sensitive_access(filename: str, comm: str = "") -> bool:
    """Return True if an OPEN of *filename* by *comm* warrants immediate triage.
    Only HIGH sensitivity targets (e.g. shadow, private keys, sudoers) trigger immediate triage.
    """
    comm_clean = os.path.basename((comm or "").strip()).lower()
    if comm_clean in SENSITIVE_FILE_ALLOWLIST:
        return False
    fname = (filename or "").rstrip("\x00").strip()
    if fname in SENSITIVE_FILES_HIGH:
        return True
    if any(fname.startswith(p) for p in SENSITIVE_PFXS_HIGH):
        return True
    return False

# ── per-process baseline (exponential moving average, no ML library) ──────────

_bl_lock = threading.Lock()
_baseline: dict = defaultdict(lambda: {
    "exec_avg": 0.0,
    "net_avg":  0.0,
    "open_avg": 0.0,
    "samples":  0,
})
_ALPHA = float(_R.get("baseline_alpha", 0.1))
_BASELINE_MIN_SAMPLES = int(_R.get("baseline_min_samples", 5))


def _update_baseline(comm: str, exec_n: int, net_n: int, open_n: int) -> None:
    """Update per-comm running averages with the current window counts."""
    with _bl_lock:
        b = _baseline[comm]
        n = b["samples"]
        if n == 0:
            b["exec_avg"] = float(exec_n)
            b["net_avg"]  = float(net_n)
            b["open_avg"] = float(open_n)
        else:
            b["exec_avg"] = (1 - _ALPHA) * b["exec_avg"] + _ALPHA * exec_n
            b["net_avg"]  = (1 - _ALPHA) * b["net_avg"]  + _ALPHA * net_n
            b["open_avg"] = (1 - _ALPHA) * b["open_avg"] + _ALPHA * open_n
        b["samples"] = n + 1


def _baseline_bonus(
    comm: str, exec_n: int, net_n: int, open_n: int
) -> tuple:
    """
    Return (bonus_score, reasons) if current counts deviate from baseline.
    Requires at least 5 samples before issuing a bonus (cold-start guard).
    """
    with _bl_lock:
        b = dict(_baseline.get(comm, {}))

    if not b or b.get("samples", 0) < _BASELINE_MIN_SAMPLES:
        return 0, []

    bonus   = 0
    reasons = []

    def _dev(current, avg):
        return current / max(avg, 0.5)

    thresh = _SC.get("baseline_deviation_threshold", 5)
    exec_dev = _dev(exec_n, b["exec_avg"])
    net_dev  = _dev(net_n,  b["net_avg"])

    if exec_dev >= thresh:
        bonus += _SC.get("baseline_exec_bonus", 20)
        reasons.append(
            "exec rate {:.1f}x above baseline for '{}'".format(exec_dev, comm)
        )
    if net_dev >= thresh:
        bonus += _SC.get("baseline_net_bonus", 15)
        reasons.append(
            "net connect rate {:.1f}x above baseline for '{}'".format(net_dev, comm)
        )

    return min(bonus, _SC.get("baseline_bonus_cap", 30)), reasons


# ── weighted scorer ───────────────────────────────────────────────────────────

def score_window(window: list) -> tuple:
    """
    Analyse *window* (list of event dicts, newest last) and return
    (suspicion_score 0-100, list_of_human_readable_reasons).

    score >= SCORE_THRESHOLD  -> hand to LLM
    score <  SCORE_THRESHOLD  -> discard silently

    Scoring table
    -------------
    Rule 1  webserver spawned shell         +35  / interpreter +30
    Rule 2  exec from /tmp /dev/shm         +40
    Rule 3  sensitive file accessed         +40
    Rule 4  netcat/socat executed           +35
    Rule 5  reverse-shell argv pattern      +35
    Rule 6  connection to C2 port           +25
    Rule 7  high exec rate (>10 in window)  +20
    Rule 8  high file-open rate (>25)       +20
    Rule 9  fan-out to >5 unique IPs        +15
    Rule 10 known cryptominer name          +50
    Rule 11 suspicious keyword in comm      +15
    Bonus   baseline deviation              up to +30
    """
    if not window:
        return 0, []

    score   = 0
    reasons = []

    exec_evs = [e for e in window if e.get("event_type") == "EXEC"]
    open_evs = [e for e in window if e.get("event_type") == "OPEN"]
    net_evs  = [e for e in window if e.get("event_type") == "NET_TCP"]

    latest   = window[-1]
    comm_raw = (latest.get("comm") or "").strip()
    comm     = os.path.basename(comm_raw).lower()

    # Rule 1: webserver spawned shell / interpreter
    parent_comm = ""
    if latest.get("ppid"):
        parent_comm = os.path.basename(event_store.get_comm_for_pid(latest["ppid"]) or "").lower()

    ws_present = comm in WEBSERVERS or parent_comm in WEBSERVERS or any(os.path.basename(e.get("comm") or "").lower() in WEBSERVERS for e in exec_evs)
    ws_name = comm if comm in WEBSERVERS else (parent_comm if parent_comm in WEBSERVERS else next((os.path.basename(e.get("comm") or "").lower() for e in exec_evs if os.path.basename(e.get("comm") or "").lower() in WEBSERVERS), "webserver"))

    if ws_present:
        for e in exec_evs:
            child_argv = (e.get("argv") or "").strip()
            child_comm = (e.get("comm") or "").strip()
            child_str  = child_argv.split()[0] if child_argv else child_comm
            child      = os.path.basename(child_str).lower()
            if child in SHELLS:
                score += _SC.get("webserver_spawned_shell", 40)
                reasons.append(
                    "webserver '{}' spawned shell '{}'".format(ws_name, child)
                )
                break
            if child in INTERPRETERS:
                score += _SC.get("webserver_spawned_interpreter", 30)
                reasons.append(
                    "webserver '{}' spawned interpreter '{}'".format(ws_name, child)
                )
                break

    # Rule 2: binary executed from /tmp, /dev/shm, /var/tmp
    for e in exec_evs:
        path = (e.get("filename") or e.get("argv") or "").strip()
        if any(path.startswith(p) for p in EXEC_TMP_PREFIXES):
            score += _SC.get("exec_from_tmp", 40)
            reasons.append("binary exec'd from suspicious path: {}".format(path[:80]))
            break

    # Rule 3: sensitive file accessed (tiered + allowlist)
    # Comms like ls/id/sudo legitimately read these -- skip for them
    if comm not in SENSITIVE_FILE_ALLOWLIST:
        for e in open_evs:
            fname = (e.get("filename") or "").rstrip("\x00").strip()
            if fname in SENSITIVE_FILES_HIGH or any(fname.startswith(p) for p in SENSITIVE_PFXS_HIGH):
                score += _SC.get("sensitive_file_access_high", 40)
                reasons.append("high-sensitivity file accessed: {}".format(fname))
                break
            if fname in SENSITIVE_FILES_LOW or any(fname.startswith(p) for p in SENSITIVE_PFXS_LOW):
                score += _SC.get("sensitive_file_access_low", 15)
                reasons.append("sensitive file accessed: {}".format(fname))
                break

    # Rule 4: netcat / socat executed
    for e in exec_evs:
        argv_str = (e.get("argv") or e.get("comm") or "").strip()
        child    = os.path.basename(argv_str.split()[0] if argv_str else "").lower()
        if child in NETCAT_TOOLS:
            score += _SC.get("netcat_tool", 35)
            reasons.append("netcat-class tool executed: '{}'".format(child))
            break

    # Rule 5: reverse-shell argument patterns
    all_args = " ".join(e.get("argv") or "" for e in window)
    for rx in _RS_RE:
        if rx.search(all_args):
            score += _SC.get("reverse_shell_pattern", 35)
            reasons.append(
                "reverse-shell argv pattern matched: r'{}'".format(rx.pattern)
            )
            break

    # Rule 6: connection to known C2 / backdoor port
    for e in net_evs:
        port = e.get("dst_port") or 0
        if port in SUSPICIOUS_PORTS:
            score += _SC.get("suspicious_port", 25)
            reasons.append("outbound connection to suspicious port {}".format(port))
            break

    # Rule 7: high exec rate (worm / fork-bomb) -- raised threshold to 15
    exec_thresh = _SC.get("high_exec_rate_threshold", 15)
    if len(exec_evs) > exec_thresh:
        score += _SC.get("high_exec_rate", 20)
        reasons.append("high exec rate: {} EXEC events in window".format(len(exec_evs)))

    # Rule 8: high WRITE open rate (ransomware) -- only count O_WRONLY/O_RDWR/O_CREAT opens
    write_open_evs = [
        e for e in open_evs
        if (e.get("open_flags", 0) & 0x3) in (_O_WRONLY, _O_RDWR)
        or (e.get("open_flags", 0) & _O_CREAT)
    ]
    write_dirs = {os.path.dirname((e.get("filename") or "").rstrip("\x00"))
                  for e in write_open_evs if e.get("filename")}
    write_thresh = _SC.get("high_open_write_rate_threshold", 20)
    if len(write_open_evs) > write_thresh:
        score += _SC.get("high_open_write_rate", 40)
        dir_info = f" across {len(write_dirs)} dirs" if len(write_dirs) > 1 else ""
        reasons.append(
            f"high write-open rate: {len(write_open_evs)} writes{dir_info} in window"
        )

    # Rule 9: fan-out to many unique IPs (port scan / lateral movement)
    unique_ips = {e.get("dst_ip") for e in net_evs if e.get("dst_ip")}
    ip_thresh  = _SC.get("ip_fanout_threshold", 8)
    if len(unique_ips) > ip_thresh:
        score += _SC.get("ip_fanout", 15)
        reasons.append(
            "fan-out to {} unique dst IPs in window".format(len(unique_ips))
        )

    # Rule 10: known cryptominer binary
    if comm in CRYPTOMINERS:
        score += _SC.get("cryptominer", 50)
        reasons.append("known cryptominer process: '{}'".format(comm))

    # Rule 11: exact comm name match (no substring -- avoids tracker-miner-fs etc.)
    if comm in SUSPICIOUS_EXACT_COMMS:
        score += _SC.get("suspicious_exact_comm", 15)
        reasons.append("suspicious process name: '{}'".format(comm))

    # Baseline deviation bonus (adaptive, up to +30)
    bonus, b_reasons = _baseline_bonus(
        comm, len(exec_evs), len(net_evs), len(open_evs)
    )
    score   += bonus
    reasons += b_reasons

    # Update baseline AFTER scoring (prevent self-contamination)
    _update_baseline(comm, len(exec_evs), len(net_evs), len(open_evs))

    return min(score, 100), reasons


# ── [COMMENTED OUT] Gemini REST call ─────────────────────────────────────────
# _GEMINI_ENDPOINT = (
#     "https://generativelanguage.googleapis.com/v1beta/models/"
#     "{model}:generateContent?key={key}"
# )
#
# def _call_gemini(payload: dict) -> dict:
#     """POST *payload* to Gemini REST API."""
#     if not GEMINI_API_KEY:
#         raise RuntimeError("GEMINI_API_KEY not set")
#     body = json.dumps({
#         "system_instruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
#         "contents": [{"parts": [{"text": json.dumps(payload, default=str)}]}],
#         "generationConfig": {"temperature": 0.2, "maxOutputTokens": 350},
#     }, default=str).encode()
#     url = _GEMINI_ENDPOINT.format(model=GEMINI_MODEL, key=GEMINI_API_KEY)
#     req = urllib.request.Request(url, data=body,
#                                  headers={"Content-Type": "application/json"},
#                                  method="POST")
#     with urllib.request.urlopen(req, timeout=30) as resp:
#         raw = json.loads(resp.read().decode())
#     text  = raw["candidates"][0]["content"]["parts"][0]["text"]
#     usage = raw.get("usageMetadata", {})
#     result = _extract_json(text)
#     result["_prompt_tokens"] = usage.get("promptTokenCount", 0)
#     result["_output_tokens"] = usage.get("candidatesTokenCount", 0)
#     return result


# ── Shared system prompt ───────────────────────────────────────────────────────

_SYSTEM_PROMPT = (
    "You are a cybersecurity analyst reviewing eBPF system-call telemetry "
    "from a Linux host. You will receive a JSON object with:\n"
    "  pid          -- process ID under analysis\n"
    "  comm         -- process name\n"
    "  container_id -- 'host' or a Docker short-ID\n"
    "  score        -- pre-computed suspicion score 0-100 from a local rule engine\n"
    "  reasons      -- list of signals that triggered the local score\n"
    "  window       -- the last N raw system events for this process\n\n"
    "Respond ONLY with a valid JSON object (no markdown fences, no extra text):\n"
    "{\n"
    '  "threat_score": <integer 0-100>,\n'
    '  "category": "<one of: benign | recon | reverse_shell | '
    "privilege_escalation | lateral_movement | data_exfiltration | "
    'ransomware | cryptominer | persistence | unknown>",\n'
    '  "explanation": "<max 120 words, plain English, suitable for a SOC analyst>"\n'
    "}"
)


def parse_first_json(text: str) -> dict:
    """
    Takes the first complete JSON object and ignores any trailing text the model adds.
    Also handles trailing commas before closing braces and unclosed JSON objects.
    """
    text = text.strip()
    idx = text.find("{")
    if idx == -1:
        raise ValueError(f"No JSON in: {text[:200]}")
    s = text[idx:]
    # Fix trailing commas before closing braces (e.g. ', }' or ',  }')
    s = re.sub(r",\s*}", "}", s)
    # If unclosed, close it
    if not s.rstrip().endswith("}"):
        s = s.rstrip().rstrip(",") + "}"
    try:
        obj, _ = json.JSONDecoder().raw_decode(s)
        return obj
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            clean = re.sub(r",\s*}", "}", m.group())
            return json.loads(clean)
        raise


def _extract_json(text: str) -> dict:
    return parse_first_json(text)


# File opens that every process does on startup (dynamic loader, locale,
# /dev/null).  They carry no signal and, in a 15-event prompt, push the
# EXEC / NET events that do out of view.
_ROUTINE_OPEN_PREFIXES = (
    "/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/",
    "/etc/ld.so.cache", "/usr/share/locale", "/usr/lib/locale",
    "/etc/locale.alias", "/usr/share/zoneinfo", "/dev/null", "/dev/tty",
    "/proc/self/", "/sys/devices/system/cpu",
)
PROMPT_MAX_EVENTS = 15


def _select_prompt_events(window: list, limit: int = PROMPT_MAX_EVENTS) -> list:
    """Pick up to *limit* events for the prompt, in time order.

    EXEC and NET events are always preferred; remaining slots go to the most
    recent non-routine OPEN / other events.
    """
    key, rest = [], []
    for i, ev in enumerate(window):
        et = ev.get("event_type")
        if et in ("EXEC", "NET_TCP", "NET"):
            key.append(i)
        elif et == "OPEN":
            fname = (ev.get("filename") or "")
            if not fname.startswith(_ROUTINE_OPEN_PREFIXES):
                rest.append(i)
        elif et not in ("FORK", "EXIT"):
            rest.append(i)
    chosen = key[-limit:]
    chosen += rest[-(limit - len(chosen)):] if len(chosen) < limit else []
    return [window[i] for i in sorted(chosen)]


def _format_window_text(payload: dict) -> str:
    pid = payload.get("pid", "?")
    comm = payload.get("comm", "unknown")
    cid = payload.get("container_id", "host")
    score = payload.get("score", 0)
    reasons = payload.get("reasons", [])
    window = payload.get("window", [])

    lines = [
        f"Process: {comm} (PID {pid}, container: {cid})",
        f"Local rule engine score: {score}/100",
        f"Triggers: {'; '.join(reasons) if reasons else 'none'}",
        "Events:",
    ]
    for ev in _select_prompt_events(window):
        etype = ev.get("event_type", "?")
        if etype == "EXEC":
            lines.append(f"  EXEC {ev.get('filename') or ''} argv={ev.get('argv') or ''}")
        elif etype == "OPEN":
            lines.append(f"  OPEN {ev.get('filename') or ''}")
        elif etype in ("NET_TCP", "NET"):
            lines.append(f"  NET connect {ev.get('dst_ip')}:{ev.get('dst_port')}")
        else:
            lines.append(f"  {etype} {ev.get('comm', '')}")
    return "\n".join(lines)


# ── Unsloth fine-tuned LLM call (OpenAI-compatible endpoint) ──────────────────

def _call_unsloth(payload: dict) -> dict:
    """
    Send *payload* to the fine-tuned Unsloth model via an OpenAI-compatible
    REST endpoint using direct urllib requests. Returns a result dict with keys:
        threat_score, category, explanation,
        _prompt_tokens, _output_tokens
    """
    instruction = (
        "You are an expert SOC triage analyst reviewing Linux eBPF telemetry.\n"
        "Analyze this process event window and assess if it is malicious or benign.\n"
        "Respond ONLY with a valid JSON object:\n"
        "{\n"
        '  "threat_score": <integer 0-100>,\n'
        '  "category": "<one of: benign | recon | reverse_shell | privilege_escalation | '
        'lateral_movement | data_exfiltration | ransomware | cryptominer | persistence>",\n'
        '  "explanation": "<max 120 words, plain English, suitable for a SOC analyst>"\n'
        "}"
    )
    window_text = _format_window_text(payload)

    url = UNSLOTH_BASE_URL if UNSLOTH_BASE_URL.endswith("/chat/completions") else f"{UNSLOTH_BASE_URL.rstrip('/')}/chat/completions"
    body = json.dumps({
        "model": UNSLOTH_MODEL,
        "messages": [{"role": "user", "content": instruction + "\n\n" + window_text}],
        "temperature": 0.1,
        "max_tokens": 450,
    }).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if UNSLOTH_API_KEY:
        headers["Authorization"] = f"Bearer {UNSLOTH_API_KEY}"

    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.load(r)

    choices = data.get("choices") or []
    text = choices[0]["message"]["content"] if choices else ""
    usage = data.get("usage", {})

    result = parse_first_json(text)
    result["_prompt_tokens"] = usage.get("prompt_tokens", 0)
    result["_output_tokens"] = usage.get("completion_tokens", 0)
    return result


# ── triage log (JSONL, one line per LLM call) ─────────────────────────────────

_log_lock = threading.Lock()


def _write_log(entry: dict) -> None:
    with _log_lock:
        new = not os.path.exists(TRIAGE_LOG)
        with open(TRIAGE_LOG, "a") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
        if new:
            file_owner.give_back(TRIAGE_LOG)


# ── rate limiter (per-PID) ────────────────────────────────────────────────────

_rl_last: dict = {}
_rl_lock = threading.Lock()


def _is_rate_limited(pid: int) -> bool:
    now = time.monotonic()
    with _rl_lock:
        last = _rl_last.get(pid, 0.0)
        if (now - last) < RATE_LIMIT_S:
            return True
        _rl_last[pid] = now
        return False


# ── alert printer ─────────────────────────────────────────────────────────────

def _print_alert(entry: dict) -> None:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"
    CYAN   = "\033[96m"

    llm_score = entry.get("llm_score")  or 0
    loc_score = entry.get("local_score") or 0
    color     = RED if (llm_score or loc_score) >= 70 else YELLOW

    reasons_str = "; ".join(entry.get("local_reasons") or []) or "n/a"
    explanation = entry.get("explanation") or ""
    category    = entry.get("category") or "unknown"
    latency     = entry.get("latency_ms") or 0
    p_tok       = entry.get("prompt_tokens") or 0
    o_tok       = entry.get("output_tokens") or 0

    bar = "━" * 66
    print(
        f"\n{BOLD}{bar}{RESET}\n"
        f"{color}{BOLD}THREAT ALERT  local={loc_score}/100  llm={llm_score}/100  [{category}]{RESET}\n"
        f"   PID={entry.get('pid')}  comm={entry.get('comm')}  container={entry.get('container_id')}\n"
        f"   {CYAN}Triggers:{RESET} {reasons_str}\n"
        f"   {DIM}{explanation}{RESET}\n"
        f"   {DIM}LLM latency={latency:.0f} ms  tokens={p_tok}+{o_tok}{RESET}\n"
        f"{color}{BOLD}{bar}{RESET}\n"
    )


# ── background worker ─────────────────────────────────────────────────────────

_work_q       = queue.Queue(maxsize=MAX_QUEUE_SIZE)
_started      = False
_started_lock = threading.Lock()


def _worker() -> None:
    """Drain _work_q, call the Unsloth LLM for each item, log results."""
    while True:
        try:
            item = _work_q.get(timeout=1.0)
        except queue.Empty:
            continue

        try:
            pid, window, local_score, reasons, t_submit = item
            t_dequeue  = perf_metrics.now_ns()
            latest       = window[-1] if window else {}
            comm         = (latest.get("comm") or "unknown").strip()
            container_id = latest.get("container_id") or "host"

            # Send only last 20 events to keep token cost low
            compact = window[-20:]

            llm_payload = {
                "pid":          pid,
                "comm":         comm,
                "container_id": container_id,
                "score":        local_score,
                "reasons":      reasons,
                "window":       compact,
            }

            ts_call    = datetime.now(timezone.utc).isoformat()
            t0         = time.perf_counter()
            result     = {}
            error      = None

            try:
                result = _call_unsloth(llm_payload)
            except Exception as exc:
                error = str(exc)
                logger.warning("LLM triage failed pid=%d comm=%s: %s", pid, comm, exc)

            latency_ms = (time.perf_counter() - t0) * 1000
            t_verdict  = perf_metrics.now_ns()

            # Step 8 latency: kernel capture of the triggering event -> verdict
            t_capture  = latest.get("ts_kernel_ns") or 0
            queue_ms   = (t_dequeue - t_submit) / 1e6
            e2e_ms     = (t_verdict - t_capture) / 1e6 if t_capture else None
            perf_metrics.record("triage_queue", t_dequeue - t_submit)
            if not error:
                perf_metrics.record("llm_call", t_verdict - t_dequeue)
                if t_capture:
                    perf_metrics.record("capture_to_verdict", t_verdict - t_capture)

            log_entry = {
                "ts":            ts_call,
                "pid":           pid,
                "comm":          comm,
                "container_id":  container_id,
                "local_score":   local_score,
                "local_reasons": reasons,
                "llm_score":     result.get("threat_score"),
                "category":      result.get("category"),
                "explanation":   result.get("explanation"),
                "latency_ms":    round(latency_ms, 2),
                "queue_ms":      round(queue_ms, 2),
                "e2e_ms":        round(e2e_ms, 2) if e2e_ms is not None else None,
                "prompt_tokens": result.get("_prompt_tokens", 0),
                "output_tokens": result.get("_output_tokens", 0),
                "error":         error,
            }

            _write_log(log_entry)

            if not error:
                try:
                    _print_alert(log_entry)
                except Exception as p_exc:
                    logger.warning("Failed to print alert: %s", p_exc)
            else:
                print(
                    "\n\033[93mLOCAL ALERT (LLM failed) "
                    f"pid={pid} comm={comm} score={local_score}/100\033[0m\n"
                    f"   {'; '.join(reasons)}\n"
                    f"   Error: {error}\n"
                )
        except Exception as exc:
            logger.exception("Unexpected error in LLM triage worker: %s", exc)
        finally:
            _work_q.task_done()


# ── public API ────────────────────────────────────────────────────────────────

def start() -> None:
    """
    Start the background LLM worker thread.
    Safe to call multiple times (idempotent).
    """
    global _started
    with _started_lock:
        if _started:
            return
        t = threading.Thread(target=_worker, daemon=True, name="llm-triage")
        t.start()
        _started = True
        logger.info(
            "llm_triage started -- model=%s threshold=%d rate_limit=%ds",
            UNSLOTH_MODEL, SCORE_THRESHOLD, RATE_LIMIT_S,
        )


def submit(pid: int, window: list) -> None:
    """
    Score *window* for *pid*.  If suspicious and not rate-limited,
    enqueue for LLM analysis.  Always returns immediately.
    """
    if not window:
        return

    local_score, reasons = score_window(window)

    if local_score < SCORE_THRESHOLD:
        return   # fast-path discard

    if _is_rate_limited(pid):
        return

    try:
        _work_q.put_nowait(
            (pid, list(window), local_score, reasons, perf_metrics.now_ns())
        )
    except queue.Full:
        logger.warning(
            "triage queue full -- alert dropped for pid=%d score=%d",
            pid, local_score,
        )
