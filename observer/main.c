#include <errno.h>
#include <getopt.h>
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
#define MAX_SLOW_EVENTS 16
#define DEFAULT_SLOW_THRESHOLD_US 1000ULL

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

static int parse_long_option(const char *str, long min, long max, long *out)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val < min || val > max)
		return -1;

	*out = val;
	return 0;
}

static int parse_u64_option(const char *str, unsigned long long max,
			    unsigned long long *out)
{
	char *end;
	unsigned long long val;

	errno = 0;
	val = strtoull(str, &end, 10);
	if (errno || end == str || *end || val > max)
		return -1;

	*out = val;
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options] PID\n"
		"  -i, --interval SEC       sample interval in seconds "
		"(default 1)\n"
		"  -d, --duration SEC       stop after SEC seconds (0 = until "
		"Ctrl-C)\n"
		"  -o, --output FILE        write JSON lines to FILE (default "
		"stdout)\n"
		"  -s, --slow-threshold-us US\n"
		"                           emit syscalls slower than US "
		"microseconds\n"
		"                           (default 1000)\n"
		"  -v, --verbose            report optional tracepoint "
		"attachments\n"
		"  -q, --quiet              suppress status messages\n"
		"  -h, --help               show this help\n",
		prog);
}

struct slow_event_buf {
	struct slow_event *events;
	int count;
	int max;
};

static int on_slow_event(void *ctx, void *data, size_t size)
{
	struct slow_event_buf *buf = ctx;

	if (size < sizeof(struct slow_event) || buf->count >= buf->max)
		return 0;
	buf->events[buf->count++] = *(const struct slow_event *)data;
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

static void extra_add(struct extra_stats *dst, const struct extra_stats *src)
{
	dst->cpu_time_ns += src->cpu_time_ns;
	dst->context_switches += src->context_switches;
	dst->cpu_migrations += src->cpu_migrations;
	dst->thread_starts += src->thread_starts;
	dst->thread_exits += src->thread_exits;
	dst->runnable_delay_ns += src->runnable_delay_ns;
	dst->off_cpu_ns += src->off_cpu_ns;
	dst->page_faults += src->page_faults;
	dst->read_bytes += src->read_bytes;
	dst->write_bytes += src->write_bytes;
	dst->io_operations += src->io_operations;
	dst->io_errors += src->io_errors;
	dst->other_syscalls += src->other_syscalls;
}

static void extra_sub(struct extra_stats *dst, const struct extra_stats *src)
{
	dst->cpu_time_ns = sub_u64(dst->cpu_time_ns, src->cpu_time_ns);
	dst->context_switches =
		sub_u64(dst->context_switches, src->context_switches);
	dst->cpu_migrations = sub_u64(dst->cpu_migrations, src->cpu_migrations);
	dst->thread_starts = sub_u64(dst->thread_starts, src->thread_starts);
	dst->thread_exits = sub_u64(dst->thread_exits, src->thread_exits);
	dst->runnable_delay_ns =
		sub_u64(dst->runnable_delay_ns, src->runnable_delay_ns);
	dst->off_cpu_ns = sub_u64(dst->off_cpu_ns, src->off_cpu_ns);
	dst->page_faults = sub_u64(dst->page_faults, src->page_faults);
	dst->read_bytes = sub_u64(dst->read_bytes, src->read_bytes);
	dst->write_bytes = sub_u64(dst->write_bytes, src->write_bytes);
	dst->io_operations = sub_u64(dst->io_operations, src->io_operations);
	dst->io_errors = sub_u64(dst->io_errors, src->io_errors);
	dst->other_syscalls = sub_u64(dst->other_syscalls, src->other_syscalls);
}

static int read_extra(const struct bpf_map *map, int ncpus,
		      struct extra_stats *percpu, struct extra_stats *total)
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
		extra_add(total, &percpu[cpu]);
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
			 const __u64 *maxs, int per_syscall_ok,
			 const struct extra_stats *extra,
			 const struct extra_stats *extra_delta,
			 double wall_delta_ns, int extra_ok,
			 const struct slow_event *events, int nevents)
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
		if (extra_delta)
			attributed += extra_delta->other_syscalls;

		if (attributed > calls) {
			if (!warned) {
				fprintf(stderr,
					"warning: per-syscall sum %llu > "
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
		if (extra_delta && extra_delta->other_syscalls) {
			printf("%s\"other\":%llu", first ? "" : ",",
			       (unsigned long long)extra_delta->other_syscalls);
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

	if (extra_ok) {
		double cpu_percent = 0.0;

		if (wall_delta_ns > 0.0)
			cpu_percent = 100.0 * (double)extra_delta->cpu_time_ns /
				      wall_delta_ns;

		printf(",\"cpu_time_ms\":%.3f",
		       (double)extra->cpu_time_ns / 1000000.0);
		printf(",\"cpu_percent\":%.2f", cpu_percent);
		printf(",\"context_switches\":%llu",
		       (unsigned long long)extra_delta->context_switches);
		printf(",\"cpu_migrations\":%llu",
		       (unsigned long long)extra_delta->cpu_migrations);
		printf(",\"thread_starts\":%llu",
		       (unsigned long long)extra_delta->thread_starts);
		printf(",\"thread_exits\":%llu",
		       (unsigned long long)extra_delta->thread_exits);
		printf(",\"runnable_delay_ms\":%.3f",
		       (double)extra_delta->runnable_delay_ns / 1000000.0);
		printf(",\"off_cpu_ms\":%.3f",
		       (double)extra_delta->off_cpu_ns / 1000000.0);
		printf(",\"page_faults\":%llu",
		       (unsigned long long)extra_delta->page_faults);
		printf(",\"read_bytes\":%llu",
		       (unsigned long long)extra_delta->read_bytes);
		printf(",\"write_bytes\":%llu",
		       (unsigned long long)extra_delta->write_bytes);
		printf(",\"io_operations\":%llu",
		       (unsigned long long)extra_delta->io_operations);
		printf(",\"io_errors\":%llu",
		       (unsigned long long)extra_delta->io_errors);
	}

	printf(",\"slow_events\":[");
	for (i = 0; i < nevents; i++) {
		name = syscall_name(events[i].syscall_id, fallback,
				    sizeof(fallback));
		printf("%s{\"timestamp_ms\":%.3f,\"pid\":%u,"
		       "\"syscall_id\":%d,\"syscall\":\"%s\","
		       "\"duration_us\":%.1f}",
		       i ? "," : "", (double)events[i].timestamp_ns / 1000000.0,
		       (unsigned int)events[i].pid, (int)events[i].syscall_id,
		       name, (double)events[i].duration_ns / 1000.0);
	}
	printf("]");

	printf("}\n");
	fflush(stdout);
}

static void disable_optional_autoattach(struct observer_bpf *skel)
{
	bpf_program__set_autoattach(skel->progs.on_sched_switch, false);
	bpf_program__set_autoattach(skel->progs.on_sched_migrate_task, false);
	bpf_program__set_autoattach(skel->progs.on_sched_wakeup, false);
	bpf_program__set_autoattach(skel->progs.on_sched_process_fork, false);
	bpf_program__set_autoattach(skel->progs.on_page_fault, false);
}

static void attach_optional(struct bpf_program *prog, const char *category,
			    const char *name, const char *label,
			    struct bpf_link **links, int *nlinks, int report)
{
	struct bpf_link *link;

	link = bpf_program__attach_tracepoint(prog, category, name);
	if (!link) {
		if (report)
			fprintf(stderr,
				"optional tracepoint %s unavailable: %s\n",
				label, strerror(errno));
		return;
	}
	if (report)
		fprintf(stderr, "attached optional tracepoint %s\n", label);
	links[(*nlinks)++] = link;
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct extra_stats prev_extra = {0}, cur_extra, delta_extra;
	struct extra_stats *percpu_extra = NULL;
	__u64 *prev_counts = NULL, *cur_counts = NULL, *delta_counts = NULL;
	__u64 *prev_time = NULL, *cur_time = NULL, *delta_time = NULL;
	__u64 *cur_max = NULL;
	__u64 *percpu_u64 = NULL;
	struct bpf_link *optional_links[8] = {0};
	struct timespec wall_prev, wall_now;
	struct thread_state main_state = {0};
	struct slow_event slow_events[MAX_SLOW_EVENTS] = {0};
	struct slow_event_buf slow_buf = {0};
	struct ring_buffer *rb = NULL;
	struct observer_bpf *skel = NULL;
	unsigned long long slow_threshold_us = DEFAULT_SLOW_THRESHOLD_US;
	static const struct option long_options[] = {
		{"interval", required_argument, 0, 'i'},
		{"duration", required_argument, 0, 'd'},
		{"output", required_argument, 0, 'o'},
		{"slow-threshold-us", required_argument, 0, 's'},
		{"verbose", no_argument, 0, 'v'},
		{"quiet", no_argument, 0, 'q'},
		{"help", no_argument, 0, 'h'},
		{0, 0, 0, 0},
	};
	const char *output_path = NULL;
	time_t run_start;
	__u64 wall_delta_ns = 0;
	__u32 main_tid;
	long duration_sec = 0;
	int interval_sec = SAMPLE_INTERVAL_SEC;
	int ring_warned = 0;
	int option_index = 0;
	int extra_warned = 0;
	int map_warned = 0;
	int nlinks = 0;
	int verbose = 0;
	int quiet = 0;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;
	int id;
	int i;
	int opt;

	while ((opt = getopt_long(argc, argv, "i:d:o:s:vqh", long_options,
				  &option_index)) != -1) {
		long value;

		switch (opt) {
		case 'i':
			if (parse_long_option(optarg, 1, 3600, &value)) {
				fprintf(stderr, "Invalid interval: %s\n",
					optarg);
				return 1;
			}
			interval_sec = value;
			break;
		case 'd':
			if (parse_long_option(optarg, 0, 86400, &value)) {
				fprintf(stderr, "Invalid duration: %s\n",
					optarg);
				return 1;
			}
			duration_sec = value;
			break;
		case 'o':
			output_path = optarg;
			break;
		case 's':
			if (parse_u64_option(optarg, 1000000000ULL,
					     &slow_threshold_us)) {
				fprintf(stderr, "Invalid slow threshold: %s\n",
					optarg);
				return 1;
			}
			break;
		case 'v':
			verbose = 1;
			break;
		case 'q':
			quiet = 1;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (optind != argc - 1 || parse_pid(argv[optind], &pid)) {
		usage(argv[0]);
		return 1;
	}

	if (output_path && strcmp(output_path, "-") != 0) {
		if (!freopen(output_path, "w", stdout)) {
			perror(output_path);
			return 1;
		}
	}

	slow_buf.events = slow_events;
	slow_buf.max = MAX_SLOW_EVENTS;

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	percpu_extra = calloc(ncpus, sizeof(*percpu_extra));
	prev_counts = calloc(MAX_SYSCALLS, sizeof(*prev_counts));
	cur_counts = calloc(MAX_SYSCALLS, sizeof(*cur_counts));
	delta_counts = calloc(MAX_SYSCALLS, sizeof(*delta_counts));
	prev_time = calloc(MAX_SYSCALLS, sizeof(*prev_time));
	cur_time = calloc(MAX_SYSCALLS, sizeof(*cur_time));
	delta_time = calloc(MAX_SYSCALLS, sizeof(*delta_time));
	cur_max = calloc(MAX_SYSCALLS, sizeof(*cur_max));
	percpu_u64 = calloc(ncpus, sizeof(*percpu_u64));
	if (!percpu || !percpu_extra || !prev_counts || !cur_counts ||
	    !delta_counts || !prev_time || !cur_time || !delta_time ||
	    !cur_max || !percpu_u64) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;
	skel->rodata->slow_threshold_ns = slow_threshold_us * 1000ULL;
	disable_optional_autoattach(skel);

	err = observer_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	main_tid = pid;
	err = bpf_map__update_elem(skel->maps.thread_state, &main_tid,
				   sizeof(main_tid), &main_state,
				   sizeof(main_state), BPF_ANY);
	if (err)
		fprintf(stderr, "warning: failed to seed thread state: %s\n",
			strerror(-err));

	err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	attach_optional(skel->progs.on_sched_switch, "sched", "sched_switch",
			"sched_switch", optional_links, &nlinks,
			verbose && !quiet);
	attach_optional(skel->progs.on_sched_migrate_task, "sched",
			"sched_migrate_task", "sched_migrate_task",
			optional_links, &nlinks, verbose && !quiet);
	attach_optional(skel->progs.on_sched_wakeup, "sched", "sched_wakeup",
			"sched_wakeup", optional_links, &nlinks,
			verbose && !quiet);
	attach_optional(skel->progs.on_sched_process_fork, "sched",
			"sched_process_fork", "sched_process_fork",
			optional_links, &nlinks, verbose && !quiet);
	attach_optional(skel->progs.on_page_fault, "exceptions",
			"page_fault_user", "page_fault_user", optional_links,
			&nlinks, verbose && !quiet);

	rb = ring_buffer__new(bpf_map__fd(skel->maps.slow_events),
			      on_slow_event, &slow_buf, NULL);
	if (!rb && !quiet)
		fprintf(stderr,
			"warning: cannot create slow-event ring buffer: %s\n",
			strerror(errno));

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	if (!quiet)
		fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);
	if (verbose && !quiet)
		fprintf(stderr,
			"interval=%ds, optional tracepoints=%d, "
			"slow threshold=%llu us\n",
			interval_sec, nlinks, slow_threshold_us);

	run_start = time(NULL);
	clock_gettime(CLOCK_MONOTONIC, &wall_prev);

	while (!stopping) {
		int per_syscall_ok = 1;
		int extra_ok;

		sleep(interval_sec);
		if (stopping)
			break; /* don't emit a partial interval */

		/*
		 * Read the per-syscall and optional maps before the aggregate
		 * stats map. A syscall can complete between two map reads, and
		 * the aggregate snapshot must be the newest one; otherwise the
		 * per-syscall sum can exceed syscall_count and the breakdown is
		 * discarded under load.
		 */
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

		err = read_extra(skel->maps.extra_stats, ncpus, percpu_extra,
				 &cur_extra);
		if (err) {
			extra_ok = 0;
			if (!extra_warned) {
				fprintf(stderr,
					"Failed to read extra stats: %s\n",
					strerror(-err));
				extra_warned = 1;
			}
		} else {
			extra_ok = 1;
			delta_extra = cur_extra;
			extra_sub(&delta_extra, &prev_extra);
			prev_extra = cur_extra;
		}

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;

		clock_gettime(CLOCK_MONOTONIC, &wall_now);
		{
			long long delta_ns;

			delta_ns = (long long)(wall_now.tv_sec -
					       wall_prev.tv_sec) *
					   1000000000LL +
				   (wall_now.tv_nsec - wall_prev.tv_nsec);
			if (delta_ns < 0)
				delta_ns = 0;
			wall_delta_ns = delta_ns;
			wall_prev = wall_now;
		}
		slow_buf.count = 0;
		if (rb) {
			while ((err = ring_buffer__poll(rb, 0)) > 0)
				;
			if (err < 0 && !ring_warned) {
				fprintf(stderr,
					"Failed to poll slow-event ring "
					"buffer: %s\n",
					strerror(-err));
				ring_warned = 1;
			}
		}

		print_sample(pid, &delta, per_syscall_ok ? delta_counts : NULL,
			     per_syscall_ok ? delta_time : NULL,
			     per_syscall_ok ? cur_max : NULL, per_syscall_ok,
			     extra_ok ? &cur_extra : NULL,
			     extra_ok ? &delta_extra : NULL,
			     extra_ok ? (double)wall_delta_ns : 0.0, extra_ok,
			     slow_events, slow_buf.count);

		if (duration_sec > 0 &&
		    (long)(time(NULL) - run_start) >= duration_sec)
			break;
	}
	ret = 0;

out:
	for (i = 0; i < nlinks; i++)
		bpf_link__destroy(optional_links[i]);
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	free(percpu);
	free(percpu_extra);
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
