/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

/* Upper bound for the per-syscall arrays (x86_64 uses well below this). */
#define MAX_SYSCALLS 1024

/* x86_64 syscall ids used for I/O accounting. */
#define SYSCALL_ID_READ 0
#define SYSCALL_ID_WRITE 1
#define SYSCALL_ID_SENDTO 44
#define SYSCALL_ID_RECVFROM 45
#define SYSCALL_ID_SENDMSG 46
#define SYSCALL_ID_RECVMSG 47

enum thread_activity {
	THREAD_RUNNING = 0,
	THREAD_RUNNABLE = 1,
	THREAD_OFFCPU = 2,
};

struct thread_state {
	__u64 last_on_cpu_ns;
	__u64 runnable_since_ns;
	__u64 off_cpu_since_ns;
	__u32 state;
	__u32 pad;
};

struct extra_stats {
	__u64 cpu_time_ns;
	__u64 context_switches;
	__u64 cpu_migrations;
	__u64 thread_starts;
	__u64 thread_exits;
	__u64 runnable_delay_ns;
	__u64 off_cpu_ns;
	__u64 page_faults;
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 io_operations;
	__u64 io_errors;
	__u64 other_syscalls;
};

struct slow_event {
	__u64 timestamp_ns;
	__u64 duration_ns;
	__u32 pid;
	__s32 syscall_id;
};

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
};

#endif /* OBSERVER_H */
