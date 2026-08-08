/* ═══════════════════════════════════════════════════════════════
 * file_monitor.c  —  File-open probe
 *
 * Probe target (resolved at runtime by monitor.py):
 *   OPEN  → do_sys_openat2  or  do_sys_open
 *
 * Signature (do_sys_openat2):
 *   long do_sys_openat2(int dfd, const char __user *filename,
 *                        struct open_how *how)
 *   PT_REGS_PARM2 → filename pointer (user-space address)
 *
 * Stack note:
 *   struct event is 560 bytes > 512-byte BPF stack limit.
 *   Uses event_heap (BPF_PERCPU_ARRAY from common.h) as scratch.
 * ═══════════════════════════════════════════════════════════════ */

/* common.h is prepended by the Python loader — do not include here */


/* ══════════════════════════════
   OPEN
   ══════════════════════════════ */
int trace_open(struct pt_regs *ctx)
{
    /* ── get per-cpu scratch buffer (avoids 512-byte stack limit) ── */
    u32 zero = 0;
    struct event *e = event_heap.lookup(&zero);
    if (!e) return 0;
    __builtin_memset(e, 0, sizeof(*e));

    /* ── identity ── */
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid       = pid_tgid >> 32;
    e->ppid      = 0;
    e->cgroup_id = bpf_get_current_cgroup_id();

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->type, "OPEN", 4);

    /* ── filename capture ─────────────────────────────────────────
     * do_sys_openat2(int dfd, const char __user *filename, ...)
     *                          ^^^^^^^^ PARM2
     *
     * bpf_probe_read_user_str() copies bytes from user-space and
     * always NUL-terminates; returns the number of bytes read
     * (including the NUL) on success, or a negative errno.
     * ──────────────────────────────────────────────────────────── */
    const char *fname_ptr = (const char *)PT_REGS_PARM2(ctx);
    if (fname_ptr)
        bpf_probe_read_user_str(e->filename, sizeof(e->filename), fname_ptr);

    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}
