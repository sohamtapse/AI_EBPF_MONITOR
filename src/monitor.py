#!/usr/bin/env python3

from bcc import BPF
import os
import sys
import ctypes
import subprocess
from datetime import datetime


# ─────────────────────────────────────────
#  PATH SETUP
# ─────────────────────────────────────────

bpf_path = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "../bpf/exec_monitor.c"
)

if not os.path.exists(bpf_path):
    print(f"[ERROR] BPF source not found at: {bpf_path}")
    sys.exit(1)


# ─────────────────────────────────────────
#  COMPILE & LOAD
# ─────────────────────────────────────────

print("[*] Compiling BPF program...")
b = BPF(src_file=bpf_path)
print("[*] BPF program loaded\n")


# ─────────────────────────────────────────
#  SYMBOL HELPERS
# ─────────────────────────────────────────

def symbol_exists(sym):
    r = subprocess.run(
        ["grep", "-cw", sym, "/proc/kallsyms"],
        capture_output=True, text=True
    )
    return r.returncode == 0 and int(r.stdout.strip()) > 0

def find_symbol(candidates):
    for sym in candidates:
        if symbol_exists(sym):
            return sym
    return None


# ─────────────────────────────────────────
#  ATTACH KPROBES
# ─────────────────────────────────────────

attached = {}

sym = find_symbol(["bprm_execve", "do_execveat_common"])
if sym:
    b.attach_kprobe(event=sym, fn_name="trace_exec")
    attached["EXEC"] = sym
    print(f"[+] EXEC  → {sym}")
else:
    print("[-] EXEC  → not found")

sym = find_symbol(["kernel_clone", "_do_fork", "do_fork"])
if sym:
    b.attach_kprobe(event=sym, fn_name="trace_fork")
    attached["FORK"] = sym
    print(f"[+] FORK  → {sym}")
else:
    print("[-] FORK  → not found")

if symbol_exists("do_exit"):
    b.attach_kprobe(event="do_exit", fn_name="trace_exit")
    attached["EXIT"] = "do_exit"
    print("[+] EXIT  → do_exit")
else:
    print("[-] EXIT  → not found")

sym = find_symbol(["do_sys_openat2", "do_sys_open"])
if sym:
    b.attach_kprobe(event=sym, fn_name="trace_open")
    attached["OPEN"] = sym
    print(f"[+] OPEN  → {sym}")
else:
    print("[-] OPEN  → not found")

# KEY — tty_audit_add_data is the correct hook on kernel 6.17
if symbol_exists("tty_audit_add_data"):
    b.attach_kprobe(event="tty_audit_add_data", fn_name="trace_keys")
    attached["KEY"] = "tty_audit_add_data"
    print("[+] KEY   → tty_audit_add_data")
else:
    print("[-] KEY   → tty_audit_add_data not found")


# ─────────────────────────────────────────
#  CTYPES STRUCT
# ─────────────────────────────────────────

class KeyEvent(ctypes.Structure):
    _fields_ = [
        ("pid",   ctypes.c_uint32),
        ("comm",  ctypes.c_char * 16),
        ("buf",   ctypes.c_char * 64),
        ("count", ctypes.c_uint32),
    ]


# ─────────────────────────────────────────
#  NOISE FILTER
# ─────────────────────────────────────────

IGNORE_COMMS = {
    "kworker", "ksoftirqd", "kthread", "kswapd0",
    "systemd", "systemd-oomd", "systemd-journal",
    "python3", "python",
    "gdbus", "dbus-daemon", "dconf-service",
    "gvfsd", "InputThread","sudo" "GUsbEventThread",
    "gmain", "llvmpipe-1", "llvmpipe-0",
    # VS Code internals
    "code", "code-insiders", "node", "electron",
    "ThreadPoolForeg", "pool-gnome-shel",
}

MY_PID = os.getpid()

def is_noise(pid, comm, raw, count):
    # filter own process
    if pid == MY_PID:
        return True

    # filter by comm name — check FIRST before anything else
    if comm in IGNORE_COMMS:
        return True
    if comm.startswith("kworker"):
        return True
    if comm.startswith("kthread"):
        return True
    if comm.startswith("code"):
        return True
    if comm.startswith("sudo"):        # catches sudo, sudo-helper etc
        return True
    if comm.startswith("systemd"):
        return True
    if comm.startswith("python"):
        return True

    # must have at least 1 real printable character
    has_real = False
    for bv in raw[:count]:
        v = bv if isinstance(bv, int) else ord(bv)
        if 0x21 <= v <= 0x7e:
            has_real = True
            break
        if v in (0x0a, 0x0d, 0x7f, 0x03, 0x09):
            has_real = True
            break
    if not has_real:
        return True

    return False


# ─────────────────────────────────────────
#  KEYSTROKE DECODER
# ─────────────────────────────────────────

def decode_keystrokes(raw, count):
    out = ""
    i   = 0
    while i < count:
        bv = raw[i] if isinstance(raw[i], int) else ord(raw[i])

        if bv == 0x1b:
            i += 1
            seq = ""
            while i < count:
                nb = raw[i] if isinstance(raw[i], int) else ord(raw[i])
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
#  COLORS
# ─────────────────────────────────────────

C = {
    "EXEC":  "\033[92m",
    "FORK":  "\033[94m",
    "EXIT":  "\033[91m",
    "OPEN":  "\033[93m",
    "KEY":   "\033[95m",
    "RESET": "\033[0m",
    "DIM":   "\033[2m",
    "BOLD":  "\033[1m",
}

def timestamp():
    return datetime.now().strftime("%H:%M:%S")


# ─────────────────────────────────────────
#  CALLBACKS
# ─────────────────────────────────────────

def print_process_event(cpu, data, size):
    event    = b["events"].event(data)
    etype    = event.type.decode(errors="replace").rstrip("\x00")
    comm     = event.comm.decode(errors="replace").rstrip("\x00")
    ppid_str = f"PPID={event.ppid:<6}" if event.ppid != 0 else " " * 12
    color    = C.get(etype, "")
    print(
        f"{C['DIM']}{timestamp()}{C['RESET']} "
        f"{color}{C['BOLD']}[{etype:<4}]{C['RESET']} "
        f"PID={event.pid:<6} {ppid_str} COMM={comm}"
    )


def print_key_event(cpu, data, size):
    event = ctypes.cast(data, ctypes.POINTER(KeyEvent)).contents
    comm  = event.comm.decode(errors="replace").rstrip("\x00")
    raw   = bytes(event.buf[:event.count])

    if is_noise(event.pid, comm, raw, event.count):
        return

    keys = decode_keystrokes(raw, event.count)
    if not keys:
        return

    print(
        f"{C['DIM']}{timestamp()}{C['RESET']} "
        f"{C['KEY']}{C['BOLD']}[KEY ]{C['RESET']} "
        f"PID={event.pid:<6} {'':12} "
        f"COMM={comm:<20} INPUT={keys!r}"
    )


# ─────────────────────────────────────────
#  REGISTER BUFFERS
# ─────────────────────────────────────────

b["events"].open_perf_buffer(print_process_event, page_cnt=64)
b["key_events"].open_perf_buffer(print_key_event,  page_cnt=64)


# ─────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────

W = 58
print("\n" + "═" * W)
print(f"  {C['BOLD']}eBPF System Monitor{C['RESET']}  —  process + keystrokes")
print("═" * W)
print(f"  Kernel  : {subprocess.getoutput('uname -r')}")
print(f"  Hooked  : {', '.join(attached.keys())}")
print(
    f"  \033[92mEXEC\033[0m  \033[94mFORK\033[0m  "
    f"\033[91mEXIT\033[0m  \033[93mOPEN\033[0m  \033[95mKEY\033[0m"
)
print(f"  Ctrl+C to stop")
print("═" * W)
print(f"\n  \033[93m⚠  KEY events: type in GNOME Terminal, not VS Code\033[0m\n")


# ─────────────────────────────────────────
#  MAIN LOOP
# ─────────────────────────────────────────

while True:
    try:
        b.perf_buffer_poll(timeout=100)
    except KeyboardInterrupt:
        print(f"\n{C['DIM']}[*] Stopping...{C['RESET']}")
        sys.exit(0)