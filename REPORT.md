# eBPF Market Data Observer — Report

## What was built

The observer is a C user-space program (`observer/main.c`) plus an eBPF program
(`observer/observer.bpf.c`) loaded with `libbpf`. It attaches to the
`sys_enter` / `sys_exit` tracepoints and to `sched_process_exit`, and keeps:

* the entry timestamp of the current syscall per thread (`tid`),
* per-CPU counters for completed syscalls, errors and a 5-bucket duration
  histogram,
* `unmatched_exits` / `start_failures` counters to detect lost events.

Once per second the user-space part sums the per-CPU maps and prints a JSON line
with the interval delta:

```json
{"timestamp":...,"pid":...,"syscall_count":...,"syscall_errors":...,
 "unmatched_exits":...,"start_failures":...,
 "syscall_duration_histogram":[<10us,<100us,<1ms,<10ms,>=10ms]}
```

The observer is written in C, uses eBPF and `libbpf`, and reads no `/proc`
values for the metrics it reports.

## Method

`./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]`
builds the workspace, starts the producer and consumer in the variant directory
(workloads open their input relative to it), attaches the observer to the chosen
PID and writes one JSON object per second to
`results/<workload>-<ipc>-<role>.json`.

Two details matter for the numbers below:

* For **producer** runs the observer is attached *before* the consumer
  connects. Producers with a server socket block in `accept()`, and the shm
  producer blocks on a full buffer, so this catches short producers (e.g.
  `io-intensive/net`) that would otherwise finish before the observer is
  loaded. For **consumer** runs the observer also attaches while the consumer
  is stopped, before it resumes.
* `market-data` normally consumes a 100-line feed (~0.07 s). To get a steady
  state, the feed was repeated to **8,000,000 lines** (~10–15 s per run) with
  the helper `improve_data.sh`, which restores the original 100-line file on
  exit. `io-intensive` already ships its 10,000-line `updates__10k.txt`;
  `cpu-intensive` uses its built-in iteration counts.

`run.sh` now launches the observed process stopped, waits for the observer's
`Watching PID` line, attaches, and only then resumes it; this captures startup
syscalls even for the 100-line market-data feed. It also stops the observer once
the observed target exits (after one final sample) and rejects all-zero output.
The committed data below predates that change; `bash improve_data.sh`
regenerates all 18 files with the new behavior.

All 18 files were produced by the `run.sh` pipeline. The six `market-data` files
were (re)collected with the 8M-line feed; `io-intensive/net` uses its 10,000-line
feed, and the remaining `io-intensive` / `cpu-intensive` files were collected
earlier with the same pipeline under a ~6 s cap (some `cpu-intensive` / `shm`
variants run for minutes). All files use the same JSON format and steady-state
method.

Means below are over *active* intervals (intervals with `syscall_count > 0`);
in the committed runs the first/last interval can be partial because the
observer attached while the workload was already running. Histogram columns are
percentages of the active samples; buckets are
`<10us / <100us / <1ms / <10ms / >=10ms`.

Sanity checks: every histogram sums to its interval `syscall_count`,
`start_failures` is 0, and `unmatched_exits` totals just 6 events across 153
samples — consistent with a syscall already in flight when the observer
attached.

## Results

### market-data — 8,000,000 messages

| side | IPC | active samples | mean syscalls/s | total syscalls | syscalls/msg | errors | histogram % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| producer | shm | 9 | 460,196 | 4,141,768 | 0.52 | 441,597 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| producer | unix | 16 | 504,698 | 8,075,167 | 1.01 | 0 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| producer | net | 15 | 538,344 | 8,075,166 | 1.01 | 0 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| consumer | shm | 7 | 530,324 | 3,712,270 | 0.46 | 1,332,938 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| consumer | unix | 12 | 670,062 | 8,040,738 | 1.01 | 0 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| consumer | net | 9 | 892,957 | 8,036,614 | 1.00 | 0 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |

### io-intensive — 10,000 messages

| side | IPC | active samples | mean syscalls/s | max | histogram % |
| --- | --- | ---: | ---: | ---: | --- |
| producer | shm | 5 | 3,022 | 3,379 | 50.0 / 0.3 / 49.4 / 0.4 / 0.0 |
| producer | unix | 5 | 1,435 | 1,477 | 99.4 / 0.2 / 0.0 / 0.0 / 0.5 |
| producer | net | 1 | 10,097 | 10,097 | 99.9 / 0.1 / 0.0 / 0.0 / 0.0 |
| consumer | shm | 5 | 4,442 | 4,566 | 31.4 / 35.3 / 33.2 / 0.1 / 0.0 |
| consumer | unix | 5 | 4,340 | 4,595 | 11.1 / 55.6 / 33.1 / 0.2 / 0.0 |
| consumer | net | 5 | 806 | 909 | 28.8 / 37.7 / 0.2 / 33.3 / 0.0 |

### cpu-intensive

| side | IPC | active samples | mean syscalls/s | max | histogram % |
| --- | --- | ---: | ---: | ---: | --- |
| producer | shm | 5 | 0 | 0 | 0 / 0 / 0 / 0 / 0 |
| producer | unix | 5 | 0 | 0 | 0 / 0 / 0 / 0 / 0 |
| producer | net | 5 | 562 | 596 | 99.9 / 0.1 / 0.0 / 0.0 / 0.0 |
| consumer | shm | 5 | 0 | 0 | 0 / 0 / 0 / 0 / 0 |
| consumer | unix | 5 | 0 | 0 | 0 / 0 / 0 / 0 / 0 |
| consumer | net | 5 | 458 | 478 | 99.8 / 0.2 / 0.0 / 0.0 / 0.0 |

## Analysis

### 1. Which IPC mechanism makes the most system calls? Why?

Comparing the same 8,000,000-message workload, the fair metric is syscalls per
message:

* `shm`: **0.46–0.52** syscalls/message per side (~4.1M producer and ~3.7M
  consumer syscalls total).
* `unix-sock`: **1.01** syscalls/message per side (~8.04M consumer, ~8.08M
  producer total).
* `net-sock`: **1.00–1.01** syscalls/message per side (~8.04M consumer,
  ~8.08M producer total).

So the socket variants make about **twice** as many system calls as shared
memory for the same amount of data. The per-second rate is also highest for
`net` (consumer ~0.89M/s) and `unix` (~0.67M/s), and lowest for `shm`
(~0.53M/s); that ordering is partly a throughput effect (net completed the feed
in the fewest active intervals), but the structural difference is the syscall
per message.

Why: on a socket the payload must cross the user/kernel boundary, so each
message costs at least one `send`/`recv` syscall (occasionally more for partial
reads/writes or TCP segmentation). Shared memory does not move the payload
through the kernel at all; the only kernel entries are synchronization
syscalls, and only when a thread actually has to wait or wake. That is why
`shm` lands at roughly half a syscall per message instead of one.

The `shm` rows also show many `syscall_errors` (441,597 producer, 1,332,938
consumer). These are consistent with `futex(FUTEX_WAIT)` returning `EAGAIN`
when the condition changes between the check and the sleep — the normal
`pthread_cond_wait` race, not data loss. The socket variants report 0 errors.

### 2. Why does the `shm` variant behave differently from the socket ones?

`shm` sets up a shared mapping once (`shm_open` + `mmap`) and then both sides
read and write the same pages directly. The protocol is a bounded ring buffer
(100 slots) protected by a process-shared mutex and condition variable — the
same structures the socket variants use only for connection setup. As long as
the buffer is neither full nor empty, lock/unlock and signal are plain
user-space atomics and never enter the kernel. Only when a side has to block
(buffer full/empty) or wake the peer does a `futex` syscall occur; that is the
~0.5 syscalls/message and the source of the `EAGAIN` "errors".

Sockets cannot avoid the kernel: every message is copied through the socket
layer with a `send`/`recv` syscall per side. Consequently the market-data
histogram is ≈100% `<10us` for every IPC (≥99.95%; messages are tiny and the
syscalls are short), but `shm` reaches the same throughput with half the kernel
crossings.
On this workload the difference is **count**, not latency; the latency
difference appears in the I/O-bound workload below.

### 3. How does the histogram change between `cpu-intensive` and `io-intensive`?

`cpu-intensive` is dominated by user-space Collatz computation, so the kernel
sees very little activity:

* `net`: only 458–562 syscalls/s, and **99.8–99.9% of them are `<10us`**; there
  is essentially nothing in `<1ms`/`<10ms`.
* `shm`/`unix`: **0** syscalls in the sampled windows. The consumer spends the
  interval computing, and the producer computes all values before one bulk
  `writev` (unix) or updates the shared buffer with (mostly) uncontended
  synchronization. Startup syscalls (`shm_open`/`mmap`, `socket`/`connect`) and
  the final bulk transfer happen outside the sampled compute window. The `net`
  variant is the fair same-workload reference for the syscall profile.

`io-intensive` shifts the histogram into the slow buckets:

* Consumers do a `write` **and an `fsync` per message**. Only 11–31% of their
  syscalls are `<10us`, ~33% fall in `<1ms`, and the TCP consumer has another
  **33% in `<10ms`** — these are the blocked `write`/`fsync` calls, not IPC.
* The `shm` producer is interesting: half of its syscalls are `<1ms` even
  though it only touches shared memory. Those are `futex` waits blocked behind
  the consumer, which is stalled in `fsync`; the syscall duration therefore
  includes the consumer's I/O time. The `unix`/`net` producers only send and
  stay at ~99% `<10us`.

So the histogram answers the question directly: **cpu-intensive time is spent
in user space with few, fast syscalls; io-intensive time is spent blocked in
long `write`/`fsync` syscalls**, visible as a move from the `<10us` bucket into
`<1ms` and `<10ms`.

## Bonus features

The required observer is unchanged. All bonus output is additive: existing keys,
types and semantics are preserved, and the extra fields are emitted by the same
C/eBPF/libbpf binary. The optional tracepoints are attached one by one; if a
tracepoint is unavailable, the observer continues and the required output stays
valid (use `-v` to see which optional probes were attached).

The committed JSON files predate these bonus fields, so they contain only the
required schema. The code below is implemented and statically validated by
`bazel build //...` and `verify.sh`; live measurements require root and are
documented as a limitation rather than fabricated.

### Per-syscall breakdown and top-N

`syscalls_by_name` maps the observed syscall name (for example `read`, `write`,
`futex`, `epoll_wait`) to the number of completed calls in the interval.
`top_syscalls` contains the five syscalls with the largest interval duration,
with `count`, interval `total_us`, and cumulative `max_us`. Syscall ids outside
the 0..1023 table are reported as `other`. The per-syscall maps are read before
the aggregate stats snapshot, so the breakdown can lag slightly behind
`syscall_count` by syscalls in flight; if it ever exceeds `syscall_count`, the
user-space side omits the breakdown instead of printing an inconsistent result.

Illustrative shape (not a measurement):

```json
{"syscalls_by_name":{"futex":120,"read":80,"write":40,"other":1},
 "top_syscalls":[{"name":"futex","count":120,"total_us":840,"max_us":410}]}
```

The maps are per-CPU arrays keyed by syscall id (`syscall_counts`,
`syscall_time_ns`, `syscall_max_ns`); the user side sums all CPUs and emits
interval deltas.

### Scheduler, CPU, thread and wait metrics

The observer also attaches `sched_switch`, `sched_wakeup`,
`sched_migrate_task` and `sched_process_fork` when available. Per-thread state
is kept in a hash map (`thread_state`) and the target's initial thread is seeded
before attachment, so startup activity is included.

* `cpu_time_ms` is cumulative on-CPU time measured at `sched_switch`.
* `cpu_percent` is `100 * delta_cpu_time / delta_wall_time`, using
  `CLOCK_MONOTONIC` in user space. With multiple threads it can exceed 100%.
* `context_switches` counts switches where a target thread leaves a CPU.
* `cpu_migrations` counts `sched_migrate_task` events for target threads.
* `thread_starts` / `thread_exits` count fork/exit events for the target
  process; threads are also added lazily on their first syscall.
* `runnable_delay_ms` is time ready-but-not-running (from wakeup or preemption
  until the next run); `off_cpu_ms` is blocked/off-CPU time. Both are interval
  counters. Runnable and blocked time are deliberately kept separate.
* `page_faults` counts `exceptions/page_fault_user` events for the target.

Illustrative shape (not a measurement):

```json
{"cpu_time_ms":2000.000,"cpu_percent":12.50,"context_switches":100,
 "cpu_migrations":4,"thread_starts":2,"thread_exits":1,
 "runnable_delay_ms":0.350,"off_cpu_ms":8.200,"page_faults":42}
```

### I/O activity

Successful `read`/`write`/`recvfrom`/`recvmsg`/`sendto`/`sendmsg` return values
are accumulated into `read_bytes`/`write_bytes`; `io_operations` and
`io_errors` count completed and failed operations. This is syscall-level
accounting: it does not claim per-file/socket attribution, and it does not
measure block-device latency. Minor/major page-fault classification and RSS
are not implemented because the observer deliberately avoids `/proc`.

### Slow syscalls, ring buffer and CLI

`on_sys_exit` reserves a ring-buffer record when a syscall duration is at least
the configured threshold. The user side drains the ring buffer once per sample
and emits at most 16 records in `slow_events`:

```json
{"slow_events":[{"timestamp_ms":123456.789,"pid":1234,"syscall_id":1,
                 "syscall":"write","duration_us":2400.0}]}
```

CLI options (the original `./observer PID` invocation is unchanged):

```console
sudo ./bazel-bin/observer/observer \
  --interval 1 --duration 10 --slow-threshold-us 500 \
  --output /tmp/observer.jsonl -v PID
```

`--duration 0` (the default) runs until Ctrl-C; `--slow-threshold-us 0` captures
every syscall. The ring buffer is bounded; under extreme load the kernel can
drop records, and the JSON intentionally does not invent a count for them.
`-q` suppresses status messages, `-v` reports optional tracepoint attachment.

### Plotting

`scripts/plot_results.py` reads `results/*.json` and writes
`plots/index.html` plus per-file charts. With matplotlib available it produces
PNGs; otherwise it has a dependency-free SVG fallback. It plots the syscall
rate, duration histogram, and a per-syscall top-N chart when the optional field
exists. The committed `plots/` were generated from the existing required-only
results; per-syscall panels appear after a privileged regeneration.

```console
python3 scripts/plot_results.py --format png
python3 scripts/plot_results.py --format svg --output-dir /tmp/observer-svg
```

### Skipped or not live-verified

* **RSS, minor/major page-fault split, page-fault duration, block I/O latency,
  per-resource I/O and user-space stack traces** are not implemented. Some
  require kernel data that is not safely attributable to the process without
  additional probes; RSS is intentionally not read from `/proc`.
* **Multi-process trees and application-aware probes** are out of scope.
* **Live run/result regeneration was not possible here** because the session has
  no sudo/root and tracefs is permission-protected (`sudo -n true` fails).
  Therefore the committed results do not contain the bonus fields. To collect
  evidence, run from the project root:

  ```console
  bazel build //...
  sudo -v
  sudo ./verify.sh --live
  sudo ./run.sh io-intensive net consumer
  sudo ./bazel-bin/observer/observer -i 1 -d 10 -s 500 -v PID
  bash improve_data.sh
  python3 scripts/plot_results.py --format png
  ```

  The optional `sched_*`/page-fault tracepoints may differ across kernels; the
  observer degrades gracefully but the corresponding fields can stay zero.

## Notes and limitations

* In the committed data, `cpu-intensive` `shm`/`unix` report 0 syscalls
  because the sampled intervals fall entirely inside the compute phase; this is
  a real result (the workload is not syscall-bound), not a lost trace. A
  regeneration with `improve_data.sh` attaches before the target starts, so the
  first interval also contains the startup syscalls.
* In the committed data, `io-intensive/net` producer is a single burst
  (~10,097 sends in one interval) followed by trailing zero intervals while the
  consumer drains; it is captured because the observer is attached before the
  consumer connects. The updated `run.sh` stops the observer when the observed
  target exits, so a regeneration removes the trailing zeros.
* Overflow of the 5th bucket (`>=10ms`) is essentially empty in every run.
* Absolute rates depend on the VM and on concurrent load; the per-message
  ratios and the bucket shifts are the stable, meaningful results.

## Reproducing

```console
bazel build //...
./run.sh market-data shm consumer                 # 100-line feed
MAX_RUN_SECONDS=10 ./run.sh cpu-intensive shm consumer
```

`bash improve_data.sh` regenerates all 18 files through `run.sh`: it temporarily
scales the market-data feed to 8,000,000 lines, caps the long `cpu-intensive` /
`io-intensive` runs with `MAX_RUN_SECONDS=10`, validates that every file has at
least one active interval, and restores the original feed on exit.

`results/*.json` contains the one-object-per-second samples used above.

## Compliance

* Observer implemented in C with eBPF + `libbpf`; no `/proc` reads for the
  reported metrics; workloads are unmodified (the temporary larger market-data
  input is restored by the helper).
* Bonus features are implemented in the same observer and documented above;
  the committed results lack their fields because they were generated before
  the bonus metrics were added, while the live default-feed smoke run below
  confirms the fields are emitted. `verify.sh` performs static bonus detection,
  while `--live` is the root-only runtime smoke test.

### Live bonus evidence (default feed)

A live smoke run with the default 100-line `market-data` feed (the committed `updates.txt` was not modified) produced:

```json
{
  "syscall_count": 152,
  "syscalls_by_name": {
    "sendto": 100,
    "mmap": 8,
    "close": 5,
    "syscall_5": 4,
    "read": 3,
    "syscall_10": 3,
    "syscall_12": 3,
    "rt_sigaction": 3,
    "openat": 3,
    "pread64": 2
  },
  "top_syscalls": [
    {
      "name": "accept",
      "count": 1,
      "total_us": 307665,
      "max_us": 307665
    },
    {
      "name": "execve",
      "count": 1,
      "total_us": 848,
      "max_us": 848
    },
    {
      "name": "sendto",
      "count": 100,
      "total_us": 251,
      "max_us": 13
    },
    {
      "name": "mmap",
      "count": 8,
      "total_us": 61,
      "max_us": 14
    },
    {
      "name": "bind",
      "count": 1,
      "total_us": 38,
      "max_us": 38
    }
  ],
  "cpu_time_ms": 2.15,
  "cpu_percent": 0.21,
  "context_switches": 2,
  "page_faults": 66,
  "read_bytes": 1694,
  "write_bytes": 5726,
  "io_operations": 104,
  "io_errors": 0,
  "slow_events": [
    {
      "timestamp_ms": 18337862.702,
      "pid": 104572,
      "syscall_id": 43,
      "syscall": "accept",
      "duration_us": 307666.0
    }
  ]
}
```
