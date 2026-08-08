/* ═══════════════════════════════════════════════════════════════
 * net_monitor.c  —  TCP connect probe (IPv4)
 *
 * Probe target:
 *   tcp_v4_connect(struct sock *sk, struct sockaddr *uaddr, int addr_len)
 *
 * We hook the *entry* of tcp_v4_connect.  At entry the destination
 * address is already set in the sockaddr_in passed as PARM2, so we
 * can read it directly without waiting for completion.
 *
 * Why tcp_v4_connect (not sys_enter_connect tracepoint)?
 *   • It fires *after* the address-family dispatch, so we only get
 *     AF_INET (IPv4) traffic — no need to filter ourselves.
 *   • The struct sockaddr_in is in kernel space at this point
 *     (already copied from user-space by the syscall layer), so
 *     bpf_probe_read_kernel() is safe and correct.
 *   • Reliable across kernel 5.x – 6.x.
 *
 * For reverse-shell detection the key fields are:
 *   daddr — who the process is connecting TO
 *   dport — on which port (4444, 1337, 9999 are classic RS ports)
 *
 * ═══════════════════════════════════════════════════════════════ */

/* common.h is prepended by the Python loader — do not include here */


/* ══════════════════════════════
   TCP CONNECT  (IPv4)
   ══════════════════════════════ */
int trace_tcp_connect(struct pt_regs *ctx)
{
    struct net_event e = {};

    /* ── identity ── */
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e.pid        = pid_tgid >> 32;
    e.cgroup_id  = bpf_get_current_cgroup_id();
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    __builtin_memcpy(e.type, "NET_TCP", 7);

    /* ── destination address ──────────────────────────────────────
     * Signature:
     *   int tcp_v4_connect(struct sock *sk,
     *                      struct sockaddr *uaddr,   ← PARM2
     *                      int addr_len)             ← PARM3
     *
     * 'uaddr' at this point is a kernel-side copy (the kernel
     * copies it in before calling tcp_v4_connect), so we use
     * bpf_probe_read_kernel.
     * ──────────────────────────────────────────────────────────── */
    struct sockaddr_in sa = {};
    struct sockaddr *uaddr = (struct sockaddr *)PT_REGS_PARM2(ctx);

    if (!uaddr)
        return 0;

    bpf_probe_read_kernel(&sa, sizeof(sa), uaddr);

    /* Only handle AF_INET (should always be true here, but be safe) */
    if (sa.sin_family != AF_INET)
        return 0;

    /* sin_addr.s_addr is already in network byte order;
     * convert to host byte order so Python socket.inet_ntoa works
     * directly without extra swapping.                            */
    e.daddr = __builtin_bswap32(sa.sin_addr.s_addr);

    /* sin_port is network byte order (big-endian); convert */
    e.dport = __builtin_bswap16(sa.sin_port);

    net_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
