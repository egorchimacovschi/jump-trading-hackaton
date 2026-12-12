#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;
const volatile __u64 slow_threshold_ns;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u64);
} syscall_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u64);
} syscall_time_ns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u64);
} syscall_max_ns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct extra_stats);
} extra_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct thread_state);
} thread_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} slow_events SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline struct extra_stats *this_cpu_extra(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&extra_stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return 4;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	__u64 pid_tgid;
	__u64 ts;
	struct syscall_stats *s;
	struct thread_state *state;
	__u32 tid;

	pid_tgid = bpf_get_current_pid_tgid();
	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		s = this_cpu_stats();
		if (s)
			s->start_failures++;
	}

	tid = pid_tgid;
	state = bpf_map_lookup_elem(&thread_state, &tid);
	if (!state) {
		struct thread_state init = {};

		init.last_on_cpu_ns = ts;
		init.state = THREAD_RUNNING;
		bpf_map_update_elem(&thread_state, &tid, &init, BPF_NOEXIST);
	} else if (state->state == THREAD_RUNNING && !state->last_on_cpu_ns) {
		state->last_on_cpu_ns = ts;
	}
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid;
	__u64 *start;
	__u64 delta;
	struct syscall_stats *s;
	struct extra_stats *extra;
	__u32 bucket;
	long id;
	__u32 sid;
	__u64 *count;
	__u64 *total;
	__u64 *max;

	pid_tgid = bpf_get_current_pid_tgid();
	if (!is_target(pid_tgid))
		return 0;

	s = this_cpu_stats();
	if (!s)
		return 0;
	extra = this_cpu_extra();

	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		s->unmatched_exits++;
		return 0;
	}

	delta = bpf_ktime_get_ns() - *start;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	if (delta >= slow_threshold_ns) {
		struct slow_event *event;

		event = bpf_ringbuf_reserve(&slow_events, sizeof(*event), 0);
		if (event) {
			event->timestamp_ns = bpf_ktime_get_ns();
			event->duration_ns = delta;
			event->pid = pid_tgid;
			event->syscall_id = ctx->id;
			bpf_ringbuf_submit(event, 0);
		}
	}

	bucket = duration_bucket(delta);
	if (bucket >= SYSCALL_HIST_BUCKETS)
		bucket = SYSCALL_HIST_BUCKETS - 1;
	s->duration_hist[bucket]++;

	if (ctx->ret < 0)
		s->errors++;

	id = ctx->id;
	if (id >= 0 && id < MAX_SYSCALLS) {
		sid = id;

		count = bpf_map_lookup_elem(&syscall_counts, &sid);
		if (count)
			(*count)++;

		total = bpf_map_lookup_elem(&syscall_time_ns, &sid);
		if (total)
			*total += delta;

		max = bpf_map_lookup_elem(&syscall_max_ns, &sid);
		if (max && delta > *max)
			*max = delta;
	} else if (extra) {
		extra->other_syscalls++;
	}

	if (extra) {
		if (id == SYSCALL_ID_READ) {
			extra->io_operations++;
			if (ctx->ret >= 0)
				extra->read_bytes += ctx->ret;
			else
				extra->io_errors++;
		} else if (id == SYSCALL_ID_WRITE) {
			extra->io_operations++;
			if (ctx->ret >= 0)
				extra->write_bytes += ctx->ret;
			else
				extra->io_errors++;
		} else if (id == SYSCALL_ID_RECVFROM ||
			   id == SYSCALL_ID_RECVMSG) {
			extra->io_operations++;
			if (ctx->ret >= 0)
				extra->read_bytes += ctx->ret;
			else
				extra->io_errors++;
		} else if (id == SYSCALL_ID_SENDTO ||
			   id == SYSCALL_ID_SENDMSG) {
			extra->io_operations++;
			if (ctx->ret >= 0)
				extra->write_bytes += ctx->ret;
			else
				extra->io_errors++;
		}
	}

	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	__u64 pid_tgid;
	__u64 now;
	__u32 tid;
	struct thread_state *state;
	struct extra_stats *extra;

	(void)ctx;
	pid_tgid = bpf_get_current_pid_tgid();
	if (!is_target(pid_tgid))
		return 0;

	tid = pid_tgid;
	now = bpf_ktime_get_ns();
	state = bpf_map_lookup_elem(&thread_state, &tid);
	extra = this_cpu_extra();
	if (state && extra) {
		if (state->last_on_cpu_ns && now > state->last_on_cpu_ns)
			extra->cpu_time_ns += now - state->last_on_cpu_ns;
		if (state->state == THREAD_OFFCPU && state->off_cpu_since_ns &&
		    now > state->off_cpu_since_ns)
			extra->off_cpu_ns += now - state->off_cpu_since_ns;
		extra->thread_exits++;
		bpf_map_delete_elem(&thread_state, &tid);
	}

	bpf_map_delete_elem(&syscall_start, &pid_tgid);
	return 0;
}

SEC("tracepoint/sched/sched_switch")
int on_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u64 now = bpf_ktime_get_ns();
	struct extra_stats *extra = this_cpu_extra();
	struct thread_state *prev;
	struct thread_state *next;
	__u32 prev_pid = ctx->prev_pid;
	__u32 next_pid = ctx->next_pid;

	if (!extra)
		return 0;

	prev = bpf_map_lookup_elem(&thread_state, &prev_pid);
	if (prev) {
		if (prev->last_on_cpu_ns && now > prev->last_on_cpu_ns)
			extra->cpu_time_ns += now - prev->last_on_cpu_ns;
		prev->last_on_cpu_ns = 0;
		extra->context_switches++;
		if (ctx->prev_state == 0) {
			prev->state = THREAD_RUNNABLE;
			prev->runnable_since_ns = now;
			prev->off_cpu_since_ns = 0;
		} else {
			prev->state = THREAD_OFFCPU;
			prev->off_cpu_since_ns = now;
			prev->runnable_since_ns = 0;
		}
	}

	next = bpf_map_lookup_elem(&thread_state, &next_pid);
	if (next) {
		if (next->state == THREAD_RUNNABLE) {
			if (next->runnable_since_ns &&
			    now > next->runnable_since_ns)
				extra->runnable_delay_ns +=
					now - next->runnable_since_ns;
		} else if (next->state == THREAD_OFFCPU) {
			if (next->off_cpu_since_ns &&
			    now > next->off_cpu_since_ns)
				extra->off_cpu_ns +=
					now - next->off_cpu_since_ns;
		}
		next->state = THREAD_RUNNING;
		next->last_on_cpu_ns = now;
		next->runnable_since_ns = 0;
		next->off_cpu_since_ns = 0;
	}

	return 0;
}

SEC("tracepoint/sched/sched_migrate_task")
int on_sched_migrate_task(struct trace_event_raw_sched_migrate_task *ctx)
{
	__u32 pid = ctx->pid;
	struct thread_state *state;
	struct extra_stats *extra;

	state = bpf_map_lookup_elem(&thread_state, &pid);
	extra = this_cpu_extra();
	if (state && extra)
		extra->cpu_migrations++;

	return 0;
}

SEC("tracepoint/sched/sched_wakeup")
int on_sched_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
	__u32 pid = ctx->pid;
	__u64 now;
	struct thread_state *state;
	struct extra_stats *extra;

	state = bpf_map_lookup_elem(&thread_state, &pid);
	if (!state || state->state != THREAD_OFFCPU)
		return 0;

	now = bpf_ktime_get_ns();
	extra = this_cpu_extra();
	if (!extra)
		return 0;

	if (state->off_cpu_since_ns && now > state->off_cpu_since_ns)
		extra->off_cpu_ns += now - state->off_cpu_since_ns;
	state->state = THREAD_RUNNABLE;
	state->runnable_since_ns = now;
	state->off_cpu_since_ns = 0;

	return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int on_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx)
{
	__u32 parent = ctx->parent_pid;
	__u32 child = ctx->child_pid;
	struct thread_state *parent_state;
	struct thread_state init = {};
	struct extra_stats *extra;

	parent_state = bpf_map_lookup_elem(&thread_state, &parent);
	if (!parent_state)
		return 0;

	extra = this_cpu_extra();
	if (!extra)
		return 0;

	init.state = THREAD_RUNNABLE;
	init.runnable_since_ns = bpf_ktime_get_ns();
	if (!bpf_map_update_elem(&thread_state, &child, &init, BPF_NOEXIST))
		extra->thread_starts++;

	return 0;
}

SEC("tracepoint/exceptions/page_fault_user")
int on_page_fault(void *ctx)
{
	struct extra_stats *extra;

	(void)ctx;
	if (!is_target(bpf_get_current_pid_tgid()))
		return 0;

	extra = this_cpu_extra();
	if (extra)
		extra->page_faults++;

	return 0;
}
