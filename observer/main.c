#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1
#define MAX_TOP_SYSCALLS 5

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static const char *syscall_name(long id, char *fallback, size_t fallback_len)
{
	switch (id) {
#ifdef SYS_read
	case SYS_read:
		return "read";
#endif
#ifdef SYS_write
	case SYS_write:
		return "write";
#endif
#ifdef SYS_openat
	case SYS_openat:
		return "openat";
#endif
#ifdef SYS_close
	case SYS_close:
		return "close";
#endif
#ifdef SYS_mmap
	case SYS_mmap:
		return "mmap";
#endif
#ifdef SYS_munmap
	case SYS_munmap:
		return "munmap";
#endif
#ifdef SYS_futex
	case SYS_futex:
		return "futex";
#endif
#ifdef SYS_nanosleep
	case SYS_nanosleep:
		return "nanosleep";
#endif
#ifdef SYS_clock_gettime
	case SYS_clock_gettime:
		return "clock_gettime";
#endif
#ifdef SYS_sendto
	case SYS_sendto:
		return "sendto";
#endif
#ifdef SYS_recvfrom
	case SYS_recvfrom:
		return "recvfrom";
#endif
#ifdef SYS_sendmsg
	case SYS_sendmsg:
		return "sendmsg";
#endif
#ifdef SYS_recvmsg
	case SYS_recvmsg:
		return "recvmsg";
#endif
#ifdef SYS_socket
	case SYS_socket:
		return "socket";
#endif
#ifdef SYS_connect
	case SYS_connect:
		return "connect";
#endif
#ifdef SYS_accept
	case SYS_accept:
		return "accept";
#endif
#ifdef SYS_bind
	case SYS_bind:
		return "bind";
#endif
#ifdef SYS_listen
	case SYS_listen:
		return "listen";
#endif
#ifdef SYS_shutdown
	case SYS_shutdown:
		return "shutdown";
#endif
#ifdef SYS_fsync
	case SYS_fsync:
		return "fsync";
#endif
#ifdef SYS_fdatasync
	case SYS_fdatasync:
		return "fdatasync";
#endif
#ifdef SYS_lseek
	case SYS_lseek:
		return "lseek";
#endif
#ifdef SYS_getpid
	case SYS_getpid:
		return "getpid";
#endif
#ifdef SYS_gettid
	case SYS_gettid:
		return "gettid";
#endif
#ifdef SYS_epoll_wait
	case SYS_epoll_wait:
		return "epoll_wait";
#endif
#ifdef SYS_poll
	case SYS_poll:
		return "poll";
#endif
#ifdef SYS_ioctl
	case SYS_ioctl:
		return "ioctl";
#endif
#ifdef SYS_fcntl
	case SYS_fcntl:
		return "fcntl";
#endif
#ifdef SYS_newfstatat
	case SYS_newfstatat:
		return "newfstatat";
#endif
#ifdef SYS_statx
	case SYS_statx:
		return "statx";
#endif
#ifdef SYS_execve
	case SYS_execve:
		return "execve";
#endif
#ifdef SYS_clone
	case SYS_clone:
		return "clone";
#endif
#ifdef SYS_clone3
	case SYS_clone3:
		return "clone3";
#endif
#ifdef SYS_exit
	case SYS_exit:
		return "exit";
#endif
#ifdef SYS_exit_group
	case SYS_exit_group:
		return "exit_group";
#endif
#ifdef SYS_rt_sigaction
	case SYS_rt_sigaction:
		return "rt_sigaction";
#endif
#ifdef SYS_rt_sigprocmask
	case SYS_rt_sigprocmask:
		return "rt_sigprocmask";
#endif
#ifdef SYS_getrandom
	case SYS_getrandom:
		return "getrandom";
#endif
#ifdef SYS_madvise
	case SYS_madvise:
		return "madvise";
#endif
#ifdef SYS_pread64
	case SYS_pread64:
		return "pread64";
#endif
#ifdef SYS_pwrite64
	case SYS_pwrite64:
		return "pwrite64";
#endif
	default:
		snprintf(fallback, fallback_len, "syscall_%ld", id);
		return fallback;
	}
}

struct top_entry {
	__u32 id;
	__u64 count;
	__u64 total_us;
	__u64 max_us;
};

static int top_better(const struct top_entry *a, const struct top_entry *b)
{
	if (a->total_us != b->total_us)
		return a->total_us > b->total_us;
	if (a->count != b->count)
		return a->count > b->count;
	return a->id < b->id;
}

static void top_insert(struct top_entry *top, int *count,
		       const struct top_entry *entry)
{
	int i;

	if (*count == MAX_TOP_SYSCALLS && !top_better(entry, &top[*count - 1]))
		return;

	i = *count < MAX_TOP_SYSCALLS ? (*count)++ : MAX_TOP_SYSCALLS - 1;
	while (i > 0 && top_better(entry, &top[i - 1])) {
		top[i] = top[i - 1];
		i--;
	}
	top[i] = *entry;
}

static void stats_add(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
}

static __u64 sub_u64(__u64 cur, __u64 prev)
{
	return cur >= prev ? cur - prev : 0;
}

static void stats_sub(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] =
			sub_u64(dst->duration_hist[b], src->duration_hist[b]);

	dst->errors = sub_u64(dst->errors, src->errors);
	dst->unmatched_exits =
		sub_u64(dst->unmatched_exits, src->unmatched_exits);
	dst->start_failures = sub_u64(dst->start_failures, src->start_failures);
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
		       int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	memset(percpu, 0, ncpus * sizeof(*percpu));
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);
	return 0;
}

static int read_percpu_u64(const struct bpf_map *map, __u32 key, int ncpus,
			   __u64 *percpu, __u64 *sum, __u64 *max)
{
	int cpu;
	int err;

	memset(percpu, 0, ncpus * sizeof(*percpu));
	err = bpf_map__lookup_elem(map, &key, sizeof(key), percpu,
				   ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	*sum = 0;
	if (max)
		*max = 0;
	for (cpu = 0; cpu < ncpus; cpu++) {
		*sum += percpu[cpu];
		if (max && percpu[cpu] > *max)
			*max = percpu[cpu];
	}
	return 0;
}

static void print_sample(pid_t pid, const struct syscall_stats *s,
			 const __u64 *counts, const __u64 *times,
			 const __u64 *maxs, int per_syscall_ok)
{
	static int warned;
	struct top_entry top[MAX_TOP_SYSCALLS];
	unsigned long long calls = 0;
	__u64 attributed = 0;
	char fallback[32];
	const char *name;
	int ntop = 0;
	int first;
	int b;
	int id;
	int i;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->duration_hist[b]);
	printf("]");

	if (per_syscall_ok) {
		for (id = 0; id < MAX_SYSCALLS; id++)
			attributed += counts[id];

		if (attributed != calls) {
			if (!warned) {
				fprintf(stderr,
					"warning: per-syscall sum %llu != "
					"syscall_count %llu; omitting "
					"breakdown\n",
					(unsigned long long)attributed, calls);
				warned = 1;
			}
			per_syscall_ok = 0;
		}
	}

	if (per_syscall_ok) {
		printf(",\"syscalls_by_name\":{");
		first = 1;
		for (id = 0; id < MAX_SYSCALLS; id++) {
			if (!counts[id])
				continue;
			name = syscall_name(id, fallback, sizeof(fallback));
			printf("%s\"%s\":%llu", first ? "" : ",", name,
			       (unsigned long long)counts[id]);
			first = 0;
		}
		printf("}");

		for (id = 0; id < MAX_SYSCALLS; id++) {
			struct top_entry entry;

			if (!counts[id])
				continue;
			entry.id = id;
			entry.count = counts[id];
			entry.total_us = times[id] / 1000;
			entry.max_us = maxs[id] / 1000;
			top_insert(top, &ntop, &entry);
		}

		printf(",\"top_syscalls\":[");
		for (i = 0; i < ntop; i++) {
			name = syscall_name(top[i].id, fallback,
					    sizeof(fallback));
			printf("%s{\"name\":\"%s\",\"count\":%llu,\"total_us\":"
			       "%llu,\"max_us\":%llu}",
			       i ? "," : "", name,
			       (unsigned long long)top[i].count,
			       (unsigned long long)top[i].total_us,
			       (unsigned long long)top[i].max_us);
		}
		printf("]");
	}

	printf("}\n");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	__u64 *prev_counts = NULL, *cur_counts = NULL, *delta_counts = NULL;
	__u64 *prev_time = NULL, *cur_time = NULL, *delta_time = NULL;
	__u64 *cur_max = NULL;
	__u64 *percpu_u64 = NULL;
	struct observer_bpf *skel = NULL;
	int map_warned = 0;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;
	int id;

	if (argc != 2 || parse_pid(argv[1], &pid)) {
		fprintf(stderr, "Usage: %s PID\n", argv[0]);
		return 1;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	prev_counts = calloc(MAX_SYSCALLS, sizeof(*prev_counts));
	cur_counts = calloc(MAX_SYSCALLS, sizeof(*cur_counts));
	delta_counts = calloc(MAX_SYSCALLS, sizeof(*delta_counts));
	prev_time = calloc(MAX_SYSCALLS, sizeof(*prev_time));
	cur_time = calloc(MAX_SYSCALLS, sizeof(*cur_time));
	delta_time = calloc(MAX_SYSCALLS, sizeof(*delta_time));
	cur_max = calloc(MAX_SYSCALLS, sizeof(*cur_max));
	percpu_u64 = calloc(ncpus, sizeof(*percpu_u64));
	if (!percpu || !prev_counts || !cur_counts || !delta_counts ||
	    !prev_time || !cur_time || !delta_time || !cur_max || !percpu_u64) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);

	while (!stopping) {
		int per_syscall_ok = 1;

		sleep(SAMPLE_INTERVAL_SEC);
		if (stopping)
			break; /* don't emit a partial interval */

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}

		for (id = 0; id < MAX_SYSCALLS; id++) {
			__u64 sum;
			__u64 max;

			err = read_percpu_u64(skel->maps.syscall_counts, id,
					      ncpus, percpu_u64, &sum, NULL);
			if (err)
				break;
			cur_counts[id] = sum;

			err = read_percpu_u64(skel->maps.syscall_time_ns, id,
					      ncpus, percpu_u64, &sum, NULL);
			if (err)
				break;
			cur_time[id] = sum;

			err = read_percpu_u64(skel->maps.syscall_max_ns, id,
					      ncpus, percpu_u64, &sum, &max);
			if (err)
				break;
			cur_max[id] = max;
		}
		if (err) {
			per_syscall_ok = 0;
			if (!map_warned) {
				fprintf(stderr,
					"Failed to read per-syscall map: %s\n",
					strerror(-err));
				map_warned = 1;
			}
		}

		if (per_syscall_ok) {
			for (id = 0; id < MAX_SYSCALLS; id++) {
				delta_counts[id] = sub_u64(cur_counts[id],
							   prev_counts[id]);
				delta_time[id] =
					sub_u64(cur_time[id], prev_time[id]);
				prev_counts[id] = cur_counts[id];
				prev_time[id] = cur_time[id];
			}
		}

		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;

		if (per_syscall_ok)
			print_sample(pid, &delta, delta_counts, delta_time,
				     cur_max, 1);
		else
			print_sample(pid, &delta, NULL, NULL, NULL, 0);
	}
	ret = 0;

out:
	observer_bpf__destroy(skel);
	free(percpu);
	free(prev_counts);
	free(cur_counts);
	free(delta_counts);
	free(prev_time);
	free(cur_time);
	free(delta_time);
	free(cur_max);
	free(percpu_u64);
	return ret;
}
