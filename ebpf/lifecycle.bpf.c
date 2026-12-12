#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>

enum event_type {
    MODULE_LOAD,
    MODULE_FREE,
    PROCESS_FORK,
    PROCESS_EXEC,
    PROCESS_EXIT,
};

struct lifecycle_event {
    u64 ts_ns;
    u64 start_ns;
    u32 type;
    u32 pid;
    char module[64];
};

struct task_key {
    u64 start_ns;
    u32 pid;
    u32 pad;
};

BPF_PERF_OUTPUT(events);
BPF_ARRAY(failures, u64, 1);
BPF_HASH(tasks, struct task_key, u8, 32768);

static __always_inline void count_failure(void)
{
    u32 key = 0;
    u64 *count = failures.lookup(&key);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline int save_module(struct bpf_raw_tracepoint_args *ctx, u32 type)
{
    struct module *mod = (struct module *)ctx->args[0];
    struct lifecycle_event event = {.ts_ns = bpf_ktime_get_ns(), .type = type};
    if (bpf_probe_read_kernel_str(event.module, sizeof(event.module), &mod->name) <= 1 ||
        events.perf_submit(ctx, &event, sizeof(event)) < 0)
        count_failure();
    return 0;
}

int on_module_load(struct bpf_raw_tracepoint_args *ctx)
{
    return save_module(ctx, MODULE_LOAD);
}

int on_module_free(struct bpf_raw_tracepoint_args *ctx)
{
    return save_module(ctx, MODULE_FREE);
}

static __always_inline int save_process(struct bpf_raw_tracepoint_args *ctx,
                                         struct task_struct *leader, u32 type)
{
    struct task_key key = {};
    if (bpf_probe_read_kernel(&key.start_ns, sizeof(key.start_ns), &leader->start_boottime) ||
        bpf_probe_read_kernel(&key.pid, sizeof(key.pid), &leader->tgid) ||
        !key.pid || !key.start_ns) {
        count_failure();
        return 0;
    }
    u8 present = 1;
    struct lifecycle_event event = {
        .ts_ns = bpf_ktime_get_ns(), .start_ns = key.start_ns, .type = type, .pid = key.pid,
    };
    if (type == PROCESS_FORK && tasks.update(&key, &present) < 0)
        count_failure();
    if (type == PROCESS_EXIT)
        tasks.delete(&key);
    if (events.perf_submit(ctx, &event, sizeof(event)) < 0)
        count_failure();
    return 0;
}

int on_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *child = (struct task_struct *)ctx->args[1];
    u32 pid, tgid;
    if (bpf_probe_read_kernel(&pid, sizeof(pid), &child->pid) ||
        bpf_probe_read_kernel(&tgid, sizeof(tgid), &child->tgid)) {
        count_failure();
        return 0;
    }
    if (pid != tgid)
        return 0;
    return save_process(ctx, child, PROCESS_FORK);
}

int on_process_exec(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (struct task_struct *)ctx->args[0];
    return save_process(ctx, task, PROCESS_EXEC);
}

int on_process_exit(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (struct task_struct *)ctx->args[0];
    struct signal_struct *signal;
    struct task_struct *leader;
    int live;
    if (bpf_probe_read_kernel(&signal, sizeof(signal), &task->signal) ||
        bpf_probe_read_kernel(&live, sizeof(live), &signal->live.counter)) {
        count_failure();
        return 0;
    }
    if (live != 0)
        return 0;
    if (bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader)) {
        count_failure();
        return 0;
    }
    return save_process(ctx, leader, PROCESS_EXIT);
}
