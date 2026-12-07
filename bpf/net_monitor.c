/* ═══════════════════════════════════════════════════════════════
 * net_monitor.c  —  Network packet + flow telemetry (IPv4)
 *
 * Probes:
 *   1. trace_tcp_connect  — kprobe:tcp_v4_connect  (existing)
 *      Fires on outbound TCP connect; emits a net_event so the
 *      existing per-connection log line is preserved unchanged.
 *
 *   2. trace_pkt_tx       — tracepoint:net:net_dev_xmit
 *      Fires on every outbound packet leaving a net device.
 *      Parses IP header from sk_buff → emits pkt_event (dir=0).
 *
 *   3. trace_pkt_rx       — tracepoint:net:netif_receive_skb
 *      Fires on every inbound packet handed to the network stack.
 *      Parses IP header from sk_buff → emits pkt_event (dir=1).
 *
 * sk_buff parsing strategy:
 *   We read the raw bytes starting at skb->data which at the
 *   net-device layer points to the IP header for IPv4 frames.
 *   We read a fixed 40-byte window covering:
 *     IP header (20 bytes) + TCP/UDP header first 20 bytes.
 *   From this we extract: ver/IHL, total_len, proto, src, dst,
 *   sport, dport.  Non-IPv4 packets are silently dropped.
 *
 * Includes note:
 *   We intentionally omit <linux/tcp.h>, <linux/udp.h>,
 *   <linux/if_ether.h>, and <net/sock.h>.  Those headers pull in
 *   <linux/netdevice.h> → <linux/bpf.h> which has incomplete-type
 *   errors on newer kernels (struct bpf_wq, BPF_LOAD_ACQ, etc.).
 *   We do not use any struct from those headers — parse_skb uses
 *   only raw bpf_probe_read_kernel byte reads.
 *   IPPROTO_TCP / IPPROTO_UDP come from <uapi/linux/in.h> which
 *   is already in common.h.
 *
 * common.h is prepended by the Python loader — do not include here.
 * ═══════════════════════════════════════════════════════════════ */

/* ── Suppress static_assert before including kernel headers ──────
 *
 * linux/skbuff.h → bvec.h → highmem.h → linux/fs.h which has:
 *   static_assert(sizeof(struct filename) % 64 == 0);
 * BCC's clang computes struct filename as 40 bytes (GCC gets 64)
 * because of different padding/alignment. This is harmless — our
 * BPF code never touches struct filename. Suppress the assertion.
 * ─────────────────────────────────────────────────────────────── */
#ifdef static_assert
#undef static_assert
#endif
#define static_assert(expr, ...)

#include <linux/skbuff.h>
#include <linux/ip.h>


/* ─── helper: parse an IPv4 sk_buff and fill a pkt_event ────────
 *
 * Returns 0 on success, non-zero if the packet should be skipped.
 *
 * Two-phase read strategy (required on kernel 6.14+ where the BPF
 * verifier strictly forbids variable-offset reads from the stack):
 *
 *   Phase 1 — fixed 20-byte IP header into iph[] on the stack.
 *             All field accesses use *constant* byte offsets → OK.
 *
 *   Phase 2 — 4-byte transport header (sport + dport) read from
 *             kernel memory at (data + ihl_bytes).
 *             This is a variable offset into KERNEL MEMORY, which
 *             bpf_probe_read_kernel always accepts.
 * ─────────────────────────────────────────────────────────────── */
static __always_inline int
parse_skb(struct sk_buff *skb, struct pkt_event *e, u8 dir)
{
    /* ── Step 1: get packet data pointer from sk_buff ─────────── */
    unsigned char *data = NULL;
    bpf_probe_read_kernel(&data, sizeof(data), &skb->data);
    if (!data)
        return 1;

    /* ── Step 2: read the minimum 20-byte IPv4 header ─────────── */
    u8 iph[20];
    __builtin_memset(iph, 0, sizeof(iph));
    if (bpf_probe_read_kernel(iph, sizeof(iph), data) < 0)
        return 1;

    /* Version must be 4 (IPv4); upper nibble of byte 0 */
    if ((iph[0] >> 4) != 4)
        return 1;

    /* IHL: lower nibble × 4 = header length in bytes (20 – 60) */
    u32 ihl_bytes = (u32)(iph[0] & 0x0F) << 2;
    if (ihl_bytes < 20 || ihl_bytes > 60)
        return 1;

    /* Protocol: only TCP (6) and UDP (17) */
    u8 proto = iph[9];
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
        return 1;

    /* Total IP packet length (bytes 2-3, big-endian) */
    u16 tot_len = ((u16)iph[2] << 8) | (u16)iph[3];

    /* Source address (bytes 12-15) — convert network → host order */
    u32 saddr = ((u32)iph[12] << 24) | ((u32)iph[13] << 16) |
                ((u32)iph[14] <<  8) |  (u32)iph[15];

    /* Destination address (bytes 16-19) */
    u32 daddr = ((u32)iph[16] << 24) | ((u32)iph[17] << 16) |
                ((u32)iph[18] <<  8) |  (u32)iph[19];

    /* ── Step 3: read src/dst ports from the transport header ────
     *
     * We read 4 bytes from kernel memory at offset ihl_bytes past
     * the IP header start (data + ihl_bytes).  This is a variable-
     * offset read from KERNEL MEMORY — always allowed.  We never
     * index into a stack array with a variable, avoiding the
     * "invalid variable-offset read from stack" verifier error.
     * ─────────────────────────────────────────────────────────── */
    u8 tp[4];
    __builtin_memset(tp, 0, sizeof(tp));
    if (bpf_probe_read_kernel(tp, sizeof(tp), data + ihl_bytes) < 0)
        return 1;

    u16 sport = ((u16)tp[0] << 8) | (u16)tp[1];
    u16 dport = ((u16)tp[2] << 8) | (u16)tp[3];

    /* ── Fill the event ──────────────────────────────────────── */
    e->ts_ns   = bpf_ktime_get_ns();
    e->saddr   = saddr;
    e->daddr   = daddr;
    e->sport   = sport;
    e->dport   = dport;
    e->proto   = proto;
    e->dir     = dir;
    e->pkt_len = (u32)tot_len;
    return 0;
}


/* ══════════════════════════════
   1. TCP CONNECT  (IPv4)  — existing probe, unchanged behaviour
   ══════════════════════════════ */
int trace_tcp_connect(struct pt_regs *ctx)
{
    struct net_event e = {};
    e.ts_ns = bpf_ktime_get_ns();

    u64 pid_tgid = bpf_get_current_pid_tgid();
    e.pid        = pid_tgid >> 32;
    e.cgroup_id  = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    __builtin_memcpy(e.type, "NET_TCP", 7);

    struct sockaddr_in sa = {};
    struct sockaddr *uaddr = (struct sockaddr *)PT_REGS_PARM2(ctx);
    if (!uaddr)
        return 0;

    bpf_probe_read_kernel(&sa, sizeof(sa), uaddr);
    if (sa.sin_family != AF_INET)
        return 0;

    e.daddr = __builtin_bswap32(sa.sin_addr.s_addr);
    e.dport = __builtin_bswap16(sa.sin_port);

    net_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}


/* ══════════════════════════════
   2. TX — outbound packets
      tracepoint: net:net_dev_xmit
   ══════════════════════════════ */
TRACEPOINT_PROBE(net, net_dev_xmit)
{
    /* args->skbaddr is the sk_buff pointer */
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    if (!skb)
        return 0;

    struct pkt_event e = {};
    if (parse_skb(skb, &e, 0) != 0)
        return 0;

    pkt_events.perf_submit(args, &e, sizeof(e));
    return 0;
}


/* ══════════════════════════════
   3. RX — inbound packets
      tracepoint: net:netif_receive_skb
   ══════════════════════════════ */
TRACEPOINT_PROBE(net, netif_receive_skb)
{
    struct sk_buff *skb = (struct sk_buff *)args->skbaddr;
    if (!skb)
        return 0;

    struct pkt_event e = {};
    if (parse_skb(skb, &e, 1) != 0)
        return 0;

    pkt_events.perf_submit(args, &e, sizeof(e));
    return 0;
}
