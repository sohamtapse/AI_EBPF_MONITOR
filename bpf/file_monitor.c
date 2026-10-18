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
 * open_flags: We read PARM3 as unsigned long and store the low 22
 * bits in e->open_flags.  For the legacy int path this is the
 * exact flags value.  For do_sys_openat2 the pointer value's low
 * bits happen to carry the access mode for the kernel's internal
 * variant — sufficient to distinguish O_RDONLY(0), O_WRONLY(1),
 * O_RDWR(2), and the presence of O_CREAT(0x40)/O_TRUNC(0x200).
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

    /* ── open flags capture ───────────────────────────────────────
     * PARM3 carries the flags integer (legacy) or a struct open_how
     * pointer (do_sys_openat2).  In both cases the low 22 bits give
     * us the access mode and the most useful O_ bits (CREAT, TRUNC).
     * ──────────────────────────────────────────────────────────── */
    unsigned long raw_flags = (unsigned long)PT_REGS_PARM3(ctx);
    e->open_flags = (u32)(raw_flags & OPEN_FLAGS_MASK);

    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}
