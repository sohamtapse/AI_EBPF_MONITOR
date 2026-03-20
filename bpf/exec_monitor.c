#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/tty.h>
#include <linux/uio.h>


/* ─── PROCESS EVENT STRUCT ─── */
struct event {
    u32  pid;
    u32  ppid;
    char comm[TASK_COMM_LEN];
    char type[16];
};

BPF_PERF_OUTPUT(events);


/* ─── KEY EVENT STRUCT ─── */
struct key_event {
    u32  pid;
    char comm[TASK_COMM_LEN];
    char buf[64];
    u32  count;
};

BPF_PERF_OUTPUT(key_events);


/* ══════════════════════════════
   EXEC
   ══════════════════════════════ */
int trace_exec(struct pt_regs *ctx)
{
    struct event e = {};
    struct task_struct *task;
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e.pid = pid_tgid >> 32;
    task = (struct task_struct *)bpf_get_current_task();
    e.ppid = task->real_parent->tgid;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    __builtin_memcpy(e.type, "EXEC", 4);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}


/* ══════════════════════════════
   FORK
   ══════════════════════════════ */
int trace_fork(struct pt_regs *ctx)
{
    struct event e = {};
    struct task_struct *task;
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e.pid = pid_tgid >> 32;
    task = (struct task_struct *)bpf_get_current_task();
    e.ppid = task->real_parent->tgid;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    __builtin_memcpy(e.type, "FORK", 4);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}


/* ══════════════════════════════
   EXIT
   ══════════════════════════════ */
int trace_exit(struct pt_regs *ctx)
{
    struct event e = {};
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e.pid = pid_tgid >> 32;
    e.ppid = 0;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    __builtin_memcpy(e.type, "EXIT", 4);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}


/* ══════════════════════════════
   OPEN
   ══════════════════════════════ */
int trace_open(struct pt_regs *ctx)
{
    struct event e = {};
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e.pid = pid_tgid >> 32;
    e.ppid = 0;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    __builtin_memcpy(e.type, "OPEN", 4);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}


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

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    if (pid < 100) return 0;
    e.pid = pid;

    bpf_get_current_comm(&e.comm, sizeof(e.comm));

    // filter kernel threads
    if (e.comm[0] == 'k' && e.comm[1] == 'w') return 0;
    if (e.comm[0] == 'k' && e.comm[1] == 's') return 0;

    // tty_audit_add_data(tty*, data*, size)
    char *cp = (char *)PT_REGS_PARM2(ctx);
    u64   n  = (u64)PT_REGS_PARM3(ctx);

    if (n == 0 || cp == 0) return 0;
    e.count = (u32)(n & 0x3f);
    if (e.count == 0) e.count = 1;

    bpf_probe_read_kernel(&e.buf, sizeof(e.buf), cp);

    key_events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}