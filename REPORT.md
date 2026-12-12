# eBPF Market Data Observer — Report

**Team 9 — Egor Chimacovschi, Vladislav Tamazlîcari**

## Team roles and contributions

Both team members contributed equally. The work was split into two complementary tracks: research/documentation/visualization, and eBPF observer implementation.

### Vladislav Tamazlîcari — research, documentation, visualization
- **Research:** studied how eBPF can observe process behavior from the kernel perspective (syscalls, scheduling, memory) and identified reference snippets used as implementation starting points.
- **Documentation:** wrote the project documentation (`README.md`, `REPORT.md`), covering architecture, build/run steps, and interpretation of results.
- **Visualization:** implemented the graphical interface for exploring collected results (`gui/observer_gui.py`, with plotting support in `scripts/plot_results.py` / `plots/`).

### Egor Chimacovschi — observer implementation
- **Kernel-side tracing (`observer/observer.bpf.c`):** mapped syscall durations to histogram buckets (TODO 1), recorded per-thread entry timestamps (TODO 2), computed durations and updated histogram/error counters on exit (TODO 3), and cleaned up per-thread state on thread exit (TODO 4).
- **User-side aggregation (`observer/main.c`):** summed per-CPU maps and computed deltas between consecutive samples (TODOs 5–6), emitting the required JSON output.
- **Integration:** connected kernel probes to user-space reporting and validated end-to-end observer runs.

### Shared responsibility
Both parts depend on each other: the observer produces the measurements, while the documentation and visualization make them analyzable and presentable. Both members share responsibility for the final submission.

## Executive summary

This submission implements a C/eBPF/libbpf observer that attaches to one target
process by PID and emits one JSON line per second with interval syscall
statistics. The required observer is complete: syscall entry/exit tracking per
thread, per-CPU counters, a five-bucket duration histogram, error accounting,
lost-event counters and cleanup on thread exit. It reads no `/proc` values for
the metrics it reports.

The same binary also implements a bonus subset: per-syscall breakdown, top-N
slowest syscalls, CPU time and utilization, context switches, CPU migrations,
runnable delay, off-CPU time, user page faults, syscall-level I/O accounting,
thread lifecycle counters, a bounded ring buffer for slow syscalls, long CLI
options, result plotting and a Tkinter dashboard for browsing all committed
scenarios.

The committed 18 result files contain **187 samples, 140 active intervals**,
with `start_failures = 0` and `unmatched_exits = 0`, and include the bonus
fields. The required checks pass:
`./verify.sh` reports **93 PASS, 0 WARN, 0 FAIL**, and
`./verify.sh --live` completed successfully on this host.

The main result is structural rather than machine-specific. For the same
8,000,000-message market-data workload, the socket variants need about **one
syscall per message per side**, while shared memory needs about **half a
syscall per message** because most synchronization stays in user space. The
histogram then separates the two failure modes: `cpu-intensive` time is spent in
user space with few fast syscalls, while `io-intensive` consumers spend their
waiting time in `fsync`, which moves a third of their syscalls into the `<1ms`
bucket.

## How to run

Run from the repository root (`JumpHack/`, contains `MODULE.bazel`).

### Prerequisites

```console
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev bpftool
ARCH=$(dpkg --print-architecture)
sudo curl -fL -o /usr/local/bin/bazel \
  "https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-$ARCH"
sudo chmod +x /usr/local/bin/bazel
# optional (GUI):
sudo apt install -y python3-tk python3-matplotlib
```

### Build

```console
bazel build //...
```

### GUI (interactive dashboard)

```console
python3 gui/observer_gui.py
```

Run as a normal user (no `sudo`). To launch a live scenario from the GUI, cache sudo first in a terminal (`sudo -v`) then press **Rulează selecția**; only the observer is elevated.

### Static HTML report (`index.html`)

```console
xdg-open plots/index.html
# or: firefox plots/index.html
```

Regenerate plots first if needed:

```console
python3 scripts/plot_results.py --format png
xdg-open plots/index.html
```

### Run observer on a workload (CLI)

```console
sudo -v   # once; do NOT run the whole script with sudo
./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]
# examples:
./run.sh io-intensive net producer
./run.sh market-data shm consumer
```

Output: `results/<workload>-<ipc>-<role>.json` (one JSON object per second). Use `RESULTS_DIR=/path` to redirect output.

### Verify

```console
sudo -v
./verify.sh
./verify.sh --live
```

## Implementation

### Required observer

The kernel-side program is in `observer/observer.bpf.c`; the user-side program is
in `observer/main.c`. The required path uses:

* `raw_syscalls/sys_enter` to store the entry timestamp per thread,
* `raw_syscalls/sys_exit` to compute the duration and update the counters,
* `sched/sched_process_exit` to remove any leftover per-thread state.

The maps are chosen so that the hot path does not contend on a single global
counter:

| Map | Type | Purpose |
| --- | ---- | ------- |
| `syscall_start` | hash, 16,384 entries | entry time keyed by `pid_tgid` |
| `stats` | per-CPU array | total syscalls, errors, histogram, lost events |
| `syscall_counts` | per-CPU array, 1,024 keys | completed calls per syscall id |
| `syscall_time_ns` | per-CPU array, 1,024 keys | aggregate duration per syscall id |
| `syscall_max_ns` | per-CPU array, 1,024 keys | maximum duration per syscall id |
| `extra_stats` | per-CPU array | scheduler, wait, fault, thread and I/O counters |
| `thread_state` | hash, 16,384 entries | per-thread scheduler state |
| `slow_events` | ring buffer, 256 KiB | individual slow-syscall records |

Once per second, user space sums the per-CPU maps, subtracts the previous
sample, and prints the required fields:

```json
{"timestamp":...,"pid":...,"syscall_count":...,"syscall_errors":...,
 "unmatched_exits":...,"start_failures":...,
 "syscall_duration_histogram":[<10us,<100us,<1ms,<10ms,>=10ms]}
```

The five histogram buckets are `<10us`, `<100us`, `<1ms`, `<10ms` and `>=10ms`.
`unmatched_exits` counts exits whose entry event was not observed, and
`start_failures` counts failures to store an entry timestamp. Both make lost
events visible instead of silently producing inconsistent data.

### Bonus features

The optional tracepoints are attached one by one. If a tracepoint is unavailable,
the observer continues and the required output remains valid; `-v` reports which
optional probes were attached.

* **Per-syscall breakdown and top-N.** `syscalls_by_name` maps syscall names to
  interval call counts. `top_syscalls` contains the five syscalls with the
  largest interval duration, with `count`, interval `total_us` and cumulative
  `max_us`. Syscall ids outside the 0..1023 table are reported as `other`.
* **CPU and scheduling.** `cpu_time_ms` is cumulative on-CPU time measured at
  `sched_switch`; `cpu_percent` is `100 * delta_cpu_time / delta_wall_time`.
  `context_switches` counts switches where a target thread leaves a CPU, and
  `cpu_migrations` counts `sched_migrate_task` events for target threads.
* **Waiting.** `runnable_delay_ms` is time ready-but-not-running, while
  `off_cpu_ms` is blocked/off-CPU time. They are kept separate so that CPU
  contention is not confused with I/O or sleep.
* **Threads and faults.** `thread_starts`/`thread_exits` count fork/exit events;
  `page_faults` counts `exceptions/page_fault_user` events for the target.
* **I/O.** Successful `read`/`write`/`recvfrom`/`recvmsg`/`sendto`/`sendmsg`
  return values are accumulated into `read_bytes`/`write_bytes`.
  `io_operations` and `io_errors` count completed and failed operations. This is
  syscall-level accounting; it does not claim per-file or per-socket attribution.
* **Slow events.** `on_sys_exit` reserves a ring-buffer record when a syscall is
  at least as long as `--slow-threshold-us` (default 1000 us). The user side
  drains the buffer once per sample and emits at most 16 records in
  `slow_events`.
* **CLI and plotting.** `--interval`, `--duration`, `--output`,
  `--slow-threshold-us`, `-v` and `-q` are supported; `./observer PID` remains
  the original 1-second/stdout/Ctrl-C mode. `scripts/plot_results.py` produces
  PNG charts, or dependency-free SVGs.
* **Dashboard.** `gui/observer_gui.py` is a Tkinter + matplotlib interface over
  the same JSON files; see below.

### Dashboard GUI

The dashboard is an optional presentation layer, not a second data source. It
reads `results/*.json`, never invents fields, and makes the collected evidence
easy to inspect during the presentation:

* 18 scenario buttons cover `market-data`, `cpu-intensive` and `io-intensive`
  across `shm`, `unix`, `net`, `consumer` and `producer`;
* the **Dashboard** tab plots syscall rate, duration histogram, per-syscall
  top-N and CPU utilization;
* the **Scheduler and waits** tab plots context switches, migrations, runnable
  delay/off-CPU time and thread lifecycle;
* the **I/O, faults, slow events** tab plots bytes, operations/errors, page
  faults and individual slow syscalls;
* the **Summary** tab reports sample counts, totals, missing bonus groups and
  the exact command for the selected scenario;
* run, copy-command, verify, regenerate-plots and open-results controls are
  available from the sidebar.

The interface labels are in Romanian, the team's working language. It deliberately
starts without root: `sudo -v` must be run once in a terminal to cache the
observer privilege, and the GUI then invokes `run.sh` as the normal user. If the
sudo cache is absent it copies the command instead of asking for a password. It
does not modify the committed `results/` files; use `submission.sh` when a new
run must be kept separately.

### Correctness details

The BPF maps are read one after another while the target keeps running, so the
per-syscall snapshot and the aggregate snapshot are not taken at exactly the same
instant. The sum of `syscalls_by_name` can therefore differ slightly from
`syscall_count` in one interval (in the committed results by at most 3,286 calls,
under 1% of a full high-rate interval). An earlier version dropped the whole
breakdown whenever the sum was larger than the total, which removed it from many
busy intervals; the breakdown is now always printed when the maps can be read.

The per-CPU map design keeps the hot path free of atomic increments. User space
is responsible for summing across CPUs and for subtracting consecutive samples;
the eBPF programs only update the current CPU's slot. Hash maps are used only
where per-thread or per-syscall keying is required.

### Deliberate scope limits

The observer tracks one target process, not a process tree. It does not
implement RSS, minor/major page-fault classification, block-device latency,
per-resource I/O attribution or user-space stack traces. RSS is intentionally
not read from `/proc`, and stack traces would require additional probe and
unwinding work beyond the intended scope. These omissions are stated openly
rather than hidden behind fabricated fields.

## Measurement method

`./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]`
builds the workspace, starts the producer and consumer in the variant directory
(the workloads open their inputs relative to it), attaches the observer to the
chosen PID and writes one JSON object per second to
`results/<workload>-<ipc>-<role>.json`.

Two details matter for the numbers below:

* **The observed process starts stopped.** `run.sh` waits for the observer's
  `Watching PID` line, attaches, and only then resumes the target. This captures
  startup syscalls even for short runs. For producer runs the observer is
  attached before the consumer connects, which matters for producers that block
  in `accept()` or on a full shared-memory buffer. Consumer runs use the same
  attach-before-resume order.
* **The market-data feed was scaled for steady state.** The shipped
  `market-data/updates.txt` has 100 lines and runs for roughly 0.07 s, which is
  too short for several one-second samples. For the committed market-data
  measurements, `improve_data.sh` temporarily wrote an 8,000,000-line copy of
  the same input and restored the original on exit. The tracked workload sources
  and the shipped `updates.txt` in this submission are unchanged. This is a
  measurement input, not a change to producer/consumer logic. The live
  default-feed run in the verification section confirms that the observer also
  works with the shipped 100-line input.

`io-intensive` already ships a 10,000-line input; `cpu-intensive` uses its
built-in iteration counts. The committed `io-intensive`/`cpu-intensive` files
were collected with the same `run.sh` pipeline, with a time cap for the variants
that run for minutes.

Means below are over **active intervals** (`syscall_count > 0`). Histogram
columns are percentages of the active samples. The first or last interval can be
partial because the observer was attached near process startup or exit.

Sanity checks on the committed data:

* every histogram sums to its interval `syscall_count`,
* `start_failures` and `unmatched_exits` are 0 in every file,
* every active interval (140 of 140) has a per-syscall breakdown.

## Results

### market-data — 8,000,000 messages

| side | IPC | active samples | mean syscalls/s | total syscalls | syscalls/msg | errors | histogram % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| producer | shm | 8 | 458,294 | 3,666,353 | 0.46 | 1,011,695 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| producer | unix | 17 | 475,012 | 8,075,209 | 1.01 | 3 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| producer | net | 15 | 538,347 | 8,075,208 | 1.01 | 2 | 99.9 / 0.1 / 0.0 / 0.0 / 0.0 |
| consumer | shm | 9 | 497,712 | 4,479,408 | 0.56 | 1,650,445 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| consumer | unix | 15 | 537,224 | 8,058,364 | 1.01 | 2 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |
| consumer | net | 10 | 805,967 | 8,059,670 | 1.01 | 2 | 100.0 / 0.0 / 0.0 / 0.0 / 0.0 |

### io-intensive — 10,000 messages

| side | IPC | active samples | mean syscalls/s | max | histogram % |
| --- | --- | ---: | ---: | ---: | --- |
| producer | shm | 8 | 2,493 | 3,003 | 50.1 / 0.3 / 48.8 / 0.9 / 0.0 |
| producer | unix | 8 | 1,268 | 1,482 | 99.2 / 0.3 / 0.0 / 0.0 / 0.5 |
| producer | net | 1 | 10,139 | 10,139 | 99.8 / 0.2 / 0.0 / 0.0 / 0.0 |
| consumer | shm | 7 | 4,289 | 4,713 | 31.5 / 35.1 / 33.2 / 0.2 / 0.0 |
| consumer | unix | 7 | 4,301 | 4,826 | 14.7 / 52.0 / 33.1 / 0.2 / 0.0 |
| consumer | net | 8 | 3,764 | 4,311 | 30.8 / 35.9 / 33.0 / 0.3 / 0.0 |

### cpu-intensive

| side | IPC | active samples | mean syscalls/s | max | histogram % |
| --- | --- | ---: | ---: | ---: | --- |
| producer | shm | 1 | 36 | 36 | 80.6 / 16.7 / 2.8 / 0.0 / 0.0 |
| producer | unix | 1 | 42 | 42 | 81.0 / 14.3 / 2.4 / 0.0 / 2.4 |
| producer | net | 11 | 471 | 562 | 99.7 / 0.2 / 0.0 / 0.0 / 0.0 |
| consumer | shm | 1 | 35 | 35 | 88.6 / 8.6 / 2.9 / 0.0 / 0.0 |
| consumer | unix | 2 | 18 | 35 | 80.6 / 13.9 / 2.8 / 0.0 / 2.8 |
| consumer | net | 11 | 441 | 522 | 99.8 / 0.1 / 0.0 / 0.0 / 0.0 |

## Analysis

### 1. Which IPC mechanism makes the most system calls? Why?

The fair comparison is syscalls per message on the same 8,000,000-message
workload:

* `shm`: **0.46** (producer) and **0.56** (consumer) syscalls/message
  (~3.7M and ~4.5M syscalls total).
* `unix-sock`: **1.01** syscalls/message per side (~8.06M consumer, ~8.08M
  producer total).
* `net-sock`: **1.01** syscalls/message per side (~8.06M consumer, ~8.08M
  producer total).

The socket variants therefore make about **twice** as many system calls as
shared memory for the same amount of data. The per-syscall breakdown shows where
they come from: the socket producers make exactly 8,000,000 `sendto` calls and
the UNIX consumer 8,000,001 `recvfrom` calls, while the `shm` variants mostly
call `futex`. The per-second rate is highest for the `net` consumer (~0.81M/s),
then `unix` (~0.54M/s) and `shm` (~0.50M/s), but a rate depends on how fast a run
finished; the fair metric is syscalls per message.

On a socket the payload must cross the user/kernel boundary, so each message
costs at least one `send`/`recv` syscall, occasionally more for partial
reads/writes or TCP segmentation. Shared memory does not move the payload
through the kernel at all; the only kernel entries are synchronization syscalls,
and only when a thread actually has to wait or wake. That is why `shm` lands at
roughly half a syscall per message instead of one.

The `shm` rows also show many `syscall_errors` (1,011,695 producer, 1,650,445
consumer). These are consistent with `futex(FUTEX_WAIT)` returning `EAGAIN` when
the condition changes between the check and the sleep — the normal
`pthread_cond_wait` race, not data loss. The socket variants report only 2–3
errors each, all in the first interval, during process startup.

### 2. Why does the `shm` variant behave differently from the socket ones?

`shm` sets up a shared mapping once (`shm_open` + `mmap`) and then both sides read
and write the same pages directly. The protocol is a bounded ring buffer (100
slots) protected by a process-shared mutex and condition variable. As long as the
buffer is neither full nor empty, lock/unlock and signal are plain user-space
atomics and never enter the kernel. Only when a side has to block (buffer
full/empty) or wake the peer does a `futex` syscall occur; that is the
0.46–0.56 syscalls/message and the source of the `EAGAIN` "errors".

Sockets cannot avoid the kernel: every message is copied through the socket
layer with a `send`/`recv` syscall per side. Consequently the market-data
histogram is approximately 100% `<10us` for every IPC (>=99.88%; messages are
tiny and the syscalls are short), but `shm` reaches the same throughput with half
the kernel crossings. On this workload the difference is **count**, not latency;
the latency difference appears in the I/O-bound workload below.

### 3. How does the histogram change between `cpu-intensive` and `io-intensive`?

`cpu-intensive` is dominated by user-space Collatz computation, so the kernel
sees very little activity:

* `net`: only 441–471 syscalls/s on average, and **99.7–99.8% of them are
  `<10us`**; almost all are `sendto` (producer) or `recvfrom` (consumer).
* `shm` (both sides) and the `unix` producer: 35–42 startup syscalls (`execve`,
  `mmap`, `openat`, …) in the first interval, then **0** while the process
  computes. The `unix` producer also waits about 306 ms in `accept` for the
  consumer.
* `unix` consumer: it does not compute during the run. The producer computes all
  values before one bulk `writev`, so the consumer sits in a single `readv`
  (shown as `syscall_19`) for 10.0 s, until the time cap ends the run.
  `cpu_percent` is 0 and `off_cpu_ms` is 10,004.

`io-intensive` moves a large part of the histogram into slower buckets:

* Consumers receive, `write` **and `fsync` every message**. The three calls are
  about equally frequent, and each takes a different time: on average about
  7–9 us for `futex`/`recvfrom`, 44–46 us for `write` and 620–650 us for
  `fsync`. This is why about 33% of their syscalls fall in `<1ms`: the disk
  flush, not IPC, dominates their waiting.
* The `shm` producer has half of its syscalls in `<1ms` although it only touches
  shared memory. These are `futex` waits (359 us on average) behind the consumer,
  which is busy in `fsync`, so the consumer's I/O time shows up in the producer.
* The `unix` producer has 99.2% of its `sendto` calls in `<10us`, but 48 calls
  take `>=10ms`: these block on a full socket buffer and account for most of its
  roughly 7 s spent in `sendto`. The `net` producer hands all 10,000 messages to
  the TCP buffer within one interval.

The histogram therefore answers the question directly: **cpu-intensive time is
spent in user space with few fast syscalls; io-intensive time is spent blocked in
syscalls**, mainly `fsync`, visible as a move from the `<10us` bucket into `<1ms`.

## Verification and live evidence

The static suite builds the workspace, checks the TODO implementations, checks
formatting and shell syntax, validates all 18 result files, checks the report and
bonus documentation, and verifies the committed deliverables.

```console
bazel build //...
./verify.sh
```

Current result:

* `bazel build //...` succeeds.
* `./verify.sh` reports **93 PASS, 0 WARN, 0 FAIL**.
* `clang-format` and shell syntax checks pass. `shellcheck` is not installed on
  this host, so that optional check is skipped.
* The dashboard compiles, and the artifact-preserving `submission.sh` runner is
  executable and passes its syntax and redirection checks.

The privileged smoke test also passes when run as a normal user after
`sudo -v`:

```console
sudo -v
./verify.sh --live
```

This runs one real `io-intensive net producer` scenario, verifies that it
produced active samples, and restores the committed result file. The script must
not be invoked through `sudo`; it elevates only the observer. Running Bazel as
root in a workspace with user-owned `bazel-*` symlinks can make Bazel follow
those symlinks and fail to load external repositories.

### Live bonus evidence (default feed)

A separate live smoke run used the shipped 100-line `market-data` input with the
`unix` producer. The following is an excerpt of the emitted JSON; startup
syscalls whose ids are outside the small name table appear as `syscall_N` in the
full output and are omitted here for readability.

```json
{
  "syscall_count": 152,
  "syscalls_by_name": {
    "sendto": 100,
    "mmap": 8,
    "close": 5,
    "read": 3,
    "write": 1,
    "openat": 3,
    "socket": 1,
    "accept": 1,
    "bind": 1,
    "listen": 1,
    "execve": 1
  },
  "top_syscalls": [
    {"name": "accept", "count": 1, "total_us": 307665, "max_us": 307665},
    {"name": "execve", "count": 1, "total_us": 848, "max_us": 848},
    {"name": "sendto", "count": 100, "total_us": 251, "max_us": 13},
    {"name": "mmap", "count": 8, "total_us": 61, "max_us": 14},
    {"name": "bind", "count": 1, "total_us": 38, "max_us": 38}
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

This run demonstrates the bonus path on the default input: the 100 `sendto`
calls match the 100-line feed, the server's `accept` waited about 308 ms for the
consumer, CPU time stayed low (`2.15 ms`, `0.21%`), the process took 66 user page
faults, and the syscall-level I/O counters counted 104 operations. The
per-syscall table and top-N list were emitted. The committed 18 result files
contain the same fields; this excerpt shows them on the short default input.

## Reproducing

Build and run a scenario:

```console
bazel build //...
./run.sh market-data shm consumer
MAX_RUN_SECONDS=10 ./run.sh cpu-intensive shm consumer
```

Run the static and live checks:

```console
./verify.sh
sudo -v
./verify.sh --live
```

Optionally regenerate all 18 results with the long market-data feed:

```console
bash improve_data.sh
python3 scripts/plot_results.py --format png
```

`improve_data.sh` temporarily scales the market-data input, regenerates every
file, validates that each has at least one active interval, and restores the
original input on exit. It is a measurement helper, not part of the observer
runtime; regenerating changes the result tables and should be followed by a
report update. The committed `results/*.json` are the files used by the tables
above.

The dashboard is started separately after caching the observer privilege:

```console
sudo -v
python3 gui/observer_gui.py
```

It reads the committed results and does not require root unless the user presses
the run button.

## Submission artifacts and runner

The submission archive is `9_Egor_Vladislav.zip` (team 9: Egor Chimacovschi and
Vladislav Tamazlîcari). It contains the full source hierarchy, this report,
`README.md`, all 18 committed `results/*.json` files, the generated PNG plots,
and the dashboard and runner scripts.

The 18 files in `results/` are the canonical artifacts used by the tables and
the GUI. `submission.sh` is the build-and-run script used for a demonstration:

1. it copies `results/` to `artifacts/committed-results/` before anything runs;
2. it compiles with `bazel build //...`;
3. it runs one scenario with `RESULTS_DIR=artifacts/runs/<timestamp>/`;
4. it leaves the submitted `results/` tree untouched.

```console
sudo -v
./submission.sh io-intensive net producer
```

The generated `artifacts/committed-results/` and `artifacts/runs/` directories
are ignored by Git; `artifacts/README.md` documents the layout. Running the raw
`./run.sh` still writes to `results/` by default, so the wrapper is preferred
when demonstrating the project after collecting the submitted data.

## Use of LLM

We used an LLM as a **study partner and reviewer**, not as a substitute for our
own work. The core ideas and the code are ours. The model helped us understand
the problem in more depth, find information faster and refine the result.

### Where the LLM helped

| Stage | Role of the LLM | Our role |
| ----- | --------------- | -------- |
| Understanding | Helped us study the project and its overall scope in depth | Asked the questions and made sure we understood the answers |
| Research | Reduced the time spent searching for the information we needed | Decided what was relevant to our observer |
| Implementation | Helped format, debug and optimize the code | Came up with the ideas, wrote the code and reviewed every change |
| Documentation | Helped organize our ideas clearly, correct mistakes and polish `README.md` and `REPORT.md` | Provided the content, core ideas and wording |

### Our working loop

Every interaction with the model followed the same cycle:

```text
our idea or question -> LLM feedback -> review of each change -> debug / rerun -> keep only what we understand
```

A suggestion was not finished when the model produced it. It was finished when
we could explain what it does and had seen it behave as expected.

### Why we worked this way

eBPF code can compile, pass the verifier and still measure the wrong thing. An
LLM answer was therefore never treated as proof. The proof was the behaviour of
the program: reruns, debugging and consistency checks on the collected data,
such as every histogram summing to its interval `syscall_count`.

### One concrete example

* **What we asked:** to check that the report matches the code and the results.
* **What the LLM found:** 55 of 138 active intervals had no `syscalls_by_name`
  or `top_syscalls`, because the observer dropped the breakdown whenever the
  per-syscall sum was larger than `syscall_count`.
* **What it proposed:** remove that check, since the maps cannot be read at
  exactly the same instant.
* **What we did:** reviewed the diff, rebuilt, regenerated all 18 result files and
  confirmed that 0 of 140 active intervals miss the breakdown.

## Notes and limitations

* `cpu-intensive` `shm`/`unix` runs are almost all zero after the first interval.
  This is a real result (the workload is not syscall-bound), not a lost trace.
* `cpu-intensive` and `io-intensive` runs are capped at 10 s, so the slow
  `cpu-intensive` variants do not run to completion.
* CPU time is added when a thread is switched out, and off-CPU time when it wakes
  up. Single intervals can therefore be uneven (`cpu_percent` of 0 followed by
  more than 100, or 10,004 ms of `off_cpu_ms` in one sample); totals over several
  intervals are the meaningful values.
* A thread preempted while running in the kernel is counted as off-CPU instead of
  runnable delay, because the tracepoint reports a different `prev_state`.
* `io-intensive/net` producer is a single burst (10,139 syscalls in one
  interval).
* The `>=10ms` bucket is almost empty, except for blocking calls such as the
  `unix` producer's `sendto` on a full socket.
* Absolute rates and ratios such as the `shm` syscalls per message vary between
  runs; they depend on the VM and on concurrent load.
* The optional scheduler and page-fault tracepoints may differ across kernels.
  The observer degrades gracefully but the corresponding fields can stay zero.

## Compliance checklist

* The observer is written in C and uses eBPF and `libbpf`.
* The observer does not read `/proc` for eBPF-collectable metrics.
* The workload source code is unmodified.
* The shipped `market-data/updates.txt` is unchanged; the longer feed used for
  steady-state measurement was temporary and restored.
* All 18 required result files are committed and pass schema validation.
* `REPORT.md` answers all three analysis questions and documents the bonus
  features, the GUI, LLM use, output examples and limitations.
* The dashboard reads the committed JSON without modifying `results/`, and
  `submission.sh` keeps demonstration output in `artifacts/`.
* The required suite passes: **93 PASS, 0 WARN, 0 FAIL**.
* The live smoke test passes: `./verify.sh --live`.
