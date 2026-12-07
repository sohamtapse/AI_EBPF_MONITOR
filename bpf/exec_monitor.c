/* ═══════════════════════════════════════════════════════════════
 * exec_monitor.c  —  EXEC / FORK / EXIT probes
 *
 * Probe targets (resolved at runtime by monitor.py):
 *   EXEC  → bprm_execve  or  do_execveat_common
 *   FORK  → kernel_clone or  _do_fork  or  do_fork
 *   EXIT  → do_exit
 *
 * Stack note:
 *   struct event is 576 bytes > 512-byte BPF stack limit.
 *   We use event_heap (BPF_PERCPU_ARRAY) declared in common.h
 *   as a per-CPU scratch buffer and get a pointer from it.
 *   __builtin_memset clears it before each use.
 * ═══════════════════════════════════════════════════════════════ */

/* common.h is prepended by the Python loader — do not include here */


/* ══════════════════════════════
   EXEC — kretprobe:bprm_execve (post-exec)
   Fires AFTER exec completes:
     • bpf_get_current_comm() returns NEW process name (e.g. xmrig, payload_atk)
     • task->mm has NEW process argv
   ══════════════════════════════ */
int trace_exec(struct pt_regs *ctx)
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
    e->cgroup_id = bpf_get_current_cgroup_id();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    bpf_probe_read_kernel(&e->ppid, sizeof(e->ppid), &task->real_parent->tgid);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->type, "EXEC", 4);

    /* ── argv capture ── */
    struct mm_struct *mm = NULL;
    bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);

    if (mm) {
        u64 arg_start = 0, arg_end = 0;
        bpf_probe_read_kernel(&arg_start, sizeof(arg_start), &mm->arg_start);
        bpf_probe_read_kernel(&arg_end,   sizeof(arg_end),   &mm->arg_end);

        u64 arg_len = arg_end - arg_start;
        if (arg_len > ARGV_BUF_SZ)
            arg_len = ARGV_BUF_SZ;

        if (arg_len > 0)
            bpf_probe_read_user(e->argv, arg_len, (void *)arg_start);
    }

    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}


/* ══════════════════════════════
   FORK
   ══════════════════════════════ */
int trace_fork(struct pt_regs *ctx)
{
    u32 zero = 0;
    struct event *e = event_heap.lookup(&zero);
    if (!e) return 0;
    __builtin_memset(e, 0, sizeof(*e));

    u64 pid_tgid = bpf_get_current_pid_tgid();
    e->ts_ns     = bpf_ktime_get_ns();
    e->pid       = pid_tgid >> 32;
    e->cgroup_id = bpf_get_current_cgroup_id();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ppid = task->real_parent->tgid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->type, "FORK", 4);

    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}


/* ══════════════════════════════
   EXIT
   ══════════════════════════════ */
int trace_exit(struct pt_regs *ctx)
{
    u32 zero = 0;
    struct event *e = event_heap.lookup(&zero);
    if (!e) return 0;
    __builtin_memset(e, 0, sizeof(*e));

    u64 pid_tgid = bpf_get_current_pid_tgid();
    e->ts_ns     = bpf_ktime_get_ns();
    e->pid       = pid_tgid >> 32;
    e->ppid      = 0;
    e->cgroup_id = bpf_get_current_cgroup_id();

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->type, "EXIT", 4);

    events.perf_submit(ctx, e, sizeof(*e));
    return 0;
}