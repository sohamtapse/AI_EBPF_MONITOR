/* ═══════════════════════════════════════════════════════════════
 * common.h  —  Shared eBPF definitions for ai-ebpf-monitor
 *
 * Include this header at the top of every BPF module.
 * The Python loader concatenates: common.h + *.c  →  BPF(text=...)
 * ═══════════════════════════════════════════════════════════════ */

#ifndef EBPF_COMMON_H
#define EBPF_COMMON_H

#ifdef static_assert
#undef static_assert
#endif
#define static_assert(expr, ...)

#ifdef _Static_assert
#undef _Static_assert
#endif
#define _Static_assert(expr, ...)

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
 *    open_flags — flags arg from openat2/open (OPEN only, else 0)
 *                 Bits: O_RDONLY=0, O_WRONLY=1, O_RDWR=2, O_CREAT=0x40
 *                 Lets the Python side distinguish reads from writes.
 * ─────────────────────────────────────────────────────────── */
struct event {
    u32  pid;
    u32  ppid;
    u64  cgroup_id;
    char comm[TASK_COMM_LEN];       /* 16 bytes */
    char type[16];
    char filename[FNAME_BUF_SZ];
    char argv[ARGV_BUF_SZ];
    u32  open_flags;                /* O_WRONLY/O_RDWR/O_CREAT etc. (OPEN only) */
    u32  _pad2;                     /* keep struct size a multiple of 8 bytes   */
    u64  ts_ns;                     /* bpf_ktime_get_ns() at capture (CLOCK_MONOTONIC) */
};

BPF_PERF_OUTPUT(events);

/* Per-CPU scratch buffer for struct event (576 B > 512 B BPF stack limit).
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
    u32  _pad2;               /* explicit pad so ts_ns is 8-byte aligned */
    u64  ts_ns;               /* bpf_ktime_get_ns() at capture (CLOCK_MONOTONIC) */
};

BPF_PERF_OUTPUT(net_events);


/* ── Packet Telemetry Event ───────────────────────────────────────
 *
 *  Emitted for every TCP/UDP packet on TX (net_dev_xmit tracepoint)
 *  and RX (netif_receive_skb tracepoint).
 *
 *  Fields:
 *    ts_ns   — kernel monotonic timestamp (bpf_ktime_get_ns)
 *    saddr   — source IPv4, host-byte-order
 *    daddr   — destination IPv4, host-byte-order
 *    sport   — source port, host-byte-order
 *    dport   — destination port, host-byte-order
 *    proto   — IPPROTO_TCP (6) or IPPROTO_UDP (17)
 *    dir     — 0 = outbound (TX), 1 = inbound (RX)
 *    pkt_len — total IP packet length in bytes
 * ─────────────────────────────────────────────────────────────── */
struct pkt_event {
    u64  ts_ns;
    u32  saddr;
    u32  daddr;
    u16  sport;
    u16  dport;
    u8   proto;
    u8   dir;       /* 0=TX/outbound  1=RX/inbound */
    u8   _pad[2];
    u32  pkt_len;
};

BPF_PERF_OUTPUT(pkt_events);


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
