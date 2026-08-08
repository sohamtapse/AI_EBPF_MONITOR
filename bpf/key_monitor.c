/* ═══════════════════════════════════════════════════════════════
 * key_monitor.c  —  TTY keystroke probe
 *
 * Probe target:
 *   tty_audit_add_data(struct tty_struct *tty,
 *                      const void *data,        ← PARM2
 *                      size_t size)             ← PARM3
 *
 * Called when the kernel's TTY audit layer records keystrokes
 * typed by the user (works on GNOME Terminal, xterm, SSH, etc.).
 *
 * Changes vs. original trace_keys:
 *   • cgroup_id added — lets Python correlate keys to containers
 *   • Early-return filter moved before the comm-check so kernel
 *     threads are rejected in O(1) without a comm lookup.
 * ═══════════════════════════════════════════════════════════════ */

/* common.h is prepended by the Python loader — do not include here */


/* ══════════════════════════════
   KEYLOG
   tty_audit_add_data signature:
   (struct tty_struct *tty,
    const void *data,
    size_t size)
   Called when bash reads keystrokes
   via copy_from_read_buf
   ══════════════════════════════ */
int trace_keys(struct pt_regs *ctx)
{
    struct key_event e = {};

    /* ── PID filter: skip PID 0 and low kernel PIDs ── */
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid      = pid_tgid >> 32;
    if (pid < 100)
        return 0;

    e.pid       = pid;
    e.cgroup_id = bpf_get_current_cgroup_id();

    bpf_get_current_comm(&e.comm, sizeof(e.comm));

    /* ── filter obvious kernel threads by comm prefix ── */
    if (e.comm[0] == 'k' && e.comm[1] == 'w') return 0;  /* kworker */
    if (e.comm[0] == 'k' && e.comm[1] == 's') return 0;  /* ksoftirqd */

    /* ── read the data pointer and length ── */
    char *cp = (char *)PT_REGS_PARM2(ctx);
    u64   n  = (u64)PT_REGS_PARM3(ctx);

    if (n == 0 || cp == 0)
        return 0;

    /* clamp to buffer size (BPF verifier requires a constant mask) */
    e.count = (u32)(n & 0x3f);
    if (e.count == 0)
        e.count = 1;

    /* data is in kernel space (tty layer buffer) */
    bpf_probe_read_kernel(&e.buf, sizeof(e.buf), cp);

    key_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
