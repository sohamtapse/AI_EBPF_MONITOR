/* ═══════════════════════════════════════════════════════════════
 * common.h  —  Shared eBPF definitions for ai-ebpf-monitor
 *
 * Include this header at the top of every BPF module.
 * The Python loader concatenates: common.h + *.c  →  BPF(text=...)
 * ═══════════════════════════════════════════════════════════════ */

#ifndef EBPF_COMMON_H
#define EBPF_COMMON_H

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <uapi/linux/in.h>      /* struct sockaddr_in, AF_INET — no bpf.h chain */

/* ── Constants ──────────────────────────────────────────────── */

/* Maximum bytes of argv to capture from a new exec */
#define ARGV_BUF_SZ  256

/* Maximum bytes of filename to capture from open */
#define FNAME_BUF_SZ 256


/* ── Process / File Event ────────────────────────────────────
 *
 *  Covers: EXEC, FORK, EXIT, OPEN
 *
 *  Fields added vs. original:
 *    cgroup_id  — container / cgroup context
 *    filename   — path arg captured in trace_open  (zeroed for others)
 *    argv       — first ARGV_BUF_SZ bytes of /proc arg area
 *                 captured in trace_exec (zeroed for others)
 * ─────────────────────────────────────────────────────────── */
struct event {
    u32  pid;
    u32  ppid;
    u64  cgroup_id;
    char comm[TASK_COMM_LEN];       /* 16 bytes */
    char type[16];
    char filename[FNAME_BUF_SZ];
    char argv[ARGV_BUF_SZ];
};

BPF_PERF_OUTPUT(events);

/* Per-CPU scratch buffer for struct event (560 B > 512 B BPF stack limit).
 * Each probe function does: u32 zero=0; struct event *e=event_heap.lookup(&zero);
 * then __builtin_memset(e,0,sizeof(*e)) before use.                          */
BPF_PERCPU_ARRAY(event_heap, struct event, 1);


/* ── Network / TCP-Connect Event ─────────────────────────────
 *
 *  Emitted by trace_tcp_connect (net_monitor.c).
 *  daddr / dport are the *destination* (remote) address/port.
 *  Both are stored in host-byte-order for easy Python display.
 * ─────────────────────────────────────────────────────────── */
struct net_event {
    u64  cgroup_id;           /* 8 bytes — first to avoid padding after u32 */
    u32  pid;
    u32  daddr;               /* destination IPv4, host-byte-order */
    u16  dport;               /* destination port, host-byte-order */
    char _pad[2];             /* explicit pad to align comm to 4 bytes */
    char comm[TASK_COMM_LEN]; /* 16 bytes */
    char type[16];            /* "NET_TCP" */
};

BPF_PERF_OUTPUT(net_events);


/* ── Keystroke Event (temporarily disabled — key_monitor.c excluded)
 *
struct key_event {
    u32  pid;
    u64  cgroup_id;
    char comm[TASK_COMM_LEN];
    char buf[64];
    u32  count;
};

BPF_PERF_OUTPUT(key_events);
 * ─────────────────────────────────────────────────────────── */

#endif /* EBPF_COMMON_H */
