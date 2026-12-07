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
 *   PT_REGS_PARM3 → struct open_how * (first member is u64 flags)
 *
 * Signature (do_sys_open — older kernels):
 *   long do_sys_open(int dfd, const char __user *filename,
 *                    int flags, umode_t mode)
 *   PT_REGS_PARM3 → int flags
 *
 * open_flags:
 *   do_sys_openat2 (default, kernel >= 5.6): PARM3 is a *kernel* pointer
 *   to struct open_how { u64 flags; u64 mode; u64 resolve; } -- we read
 *   the u64 flags it points to.
 *   do_sys_open (legacy kernels, built with -DOPEN_LEGACY): PARM3 is the
 *   int flags value itself.
 *
 * Stack note:
 *   struct event > 512-byte BPF stack limit.
 *   Uses event_heap (BPF_PERCPU_ARRAY from common.h) as scratch.
 * ═══════════════════════════════════════════════════════════════ */

/* common.h is prepended by the Python loader — do not include here */

/* Mask: keep the low 22 bits — covers all standard O_ open flags. */
#define OPEN_FLAGS_MASK 0x003FFFFF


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
    e->ts_ns     = bpf_ktime_get_ns();
    e->pid       = pid_tgid >> 32;
    e->ppid      = 0;
    e->cgroup_id = bpf_get_current_cgroup_id();

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->type, "OPEN", 4);

    /* ── filename capture ─────────────────────────────────────────
     * do_sys_openat2(int dfd, const char __user *filename, ...)
     *                          ^^^^^^^^ PARM2
     * ──────────────────────────────────────────────────────────── */
    const char *fname_ptr = (const char *)PT_REGS_PARM2(ctx);
    if (fname_ptr)
        bpf_probe_read_user_str(e->filename, sizeof(e->filename), fname_ptr);

    /* ── open flags capture ─────────────────────────────────────── */
#ifdef OPEN_LEGACY
    e->open_flags = (u32)(PT_REGS_PARM3(ctx) & OPEN_FLAGS_MASK);
#else
    u64 how_flags = 0;
    const void *how = (const void *)PT_REGS_PARM3(ctx);
    if (how)
        bpf_probe_read_kernel(&how_flags, sizeof(how_flags), how);
    e->open_flags = (u32)(how_flags & OPEN_FLAGS_MASK);
#endif

    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}
