# eBPF Market Data Observer

**Team 9 — Egor Chimacovschi, Vladislav Tamazlîcari**

> **Submission status:** the required observer (TODO 1-6), the analysis and the
> interactive dashboard are complete, 18 result files are committed, a
> substantial bonus subset is implemented, and `./verify.sh` reports no required
> failures. See [REPORT.md](REPORT.md) for measurements, design details, live
> evidence and LLM usage.

## Project at a glance

This repository contains a C/eBPF/libbpf observer that attaches to a running
process by PID and prints one JSON line per second with the process's syscall
activity from the kernel's point of view.

The required part covers:

* syscall entry/exit tracking per thread,
* per-CPU counters for completed syscalls, errors and a 5-bucket duration
  histogram,
* `unmatched_exits` and `start_failures` counters for lost-event accounting,
* interval deltas and JSONL output,
* cleanup when a thread exits.

The observer also implements a bonus subset: per-syscall breakdown and top-N,
CPU time and utilization, context switches, CPU migrations, runnable delay,
off-CPU time, user page faults, syscall-level I/O accounting, thread lifecycle
counters, a bounded ring buffer for slow syscalls, long CLI options, and
PNG/SVG plotting. A Tkinter dashboard (`gui/`) visualizes all 18 committed
scenarios and can launch a fresh run without touching the submitted artifacts.

The 18 committed result files contain 187 samples, 140 active intervals,
`start_failures = 0` and `unmatched_exits = 0`. The main result is structural:
for the same 8,000,000-message market-data workload, sockets need about one
syscall per message per side, while shared memory needs about half a syscall
per message because most synchronization stays in user space.

## How to run

All commands below are run from the repository root (`JumpHack/`, the directory that contains `MODULE.bazel`).

### 1. Prerequisites

```console
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev bpftool
```

Install Bazel (Bazelisk):

```console
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
sudo curl -fL -o /usr/local/bin/bazel \
  "https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-$ARCH"
sudo chmod +x /usr/local/bin/bazel
```

Optional, only for the GUI/dashboard:

```console
sudo apt install -y python3-tk python3-matplotlib
```

### 2. Build

```console
bazel build //...
```

### 3. Run the GUI (interactive dashboard)
![alt text](image.png)

```console
python3 gui/observer_gui.py
```

- The GUI reads the committed `results/*.json` files and shows all 18 scenarios.
- Start it as a normal user (do **not** use `sudo`).
- To run a new live scenario from the GUI, first cache sudo credentials in a terminal: `sudo -v`, then press **Rulează selecția** in the GUI. The GUI elevates only the observer.

### 4. Open the static HTML report (`index.html`)

The generated static plots/report is `plots/index.html`.

```console
xdg-open plots/index.html
```

Alternative (any browser):

```console
firefox plots/index.html
# or: google-chrome plots/index.html
```

To regenerate plots from `results/*.json` before opening:

```console
python3 scripts/plot_results.py --format png
xdg-open plots/index.html
```

### 5. Run the observer on a workload (CLI)

```console
sudo -v   # authenticate once; do NOT run the whole script with sudo
./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]
```

Examples:

```console
./run.sh io-intensive net producer
./run.sh market-data shm consumer
```

Output is written to `results/<workload>-<ipc>-<role>.json` (one JSON object per second). You can change the output directory with `RESULTS_DIR=/path/to/output`.

### 6. Verify

```console
sudo -v
./verify.sh          # static checks
./verify.sh --live   # also runs one real privileged scenario
```

## Objectives

* Learn how a process interacts with the kernel: system calls, scheduling, memory.
* Write and load your first eBPF programs (kernel side + user side).
* Use kernel-level metrics to explain why an application becomes slow.

## Statement

In trading systems, a market data feed is a stream of price updates
(`SYMBOL PRICE`) that must reach consumers as fast as possible. Even small
delays matter, and their cause is often hidden in the interaction between the
application and the operating system: too many system calls, waiting for the
CPU, context switches or page faults.

You are given producer/consumer applications that exchange data using three IPC
mechanisms:

* POSIX shared memory (`shm`),
* UNIX sockets (`unix-sock`),
* TCP sockets (`net-sock`).

The task is to build an **observer** that attaches to a running process by PID
and reports, every second, what that process is doing from the kernel's point of
view. The observer is built with [eBPF](https://ebpf.io/what-is-ebpf/), which
lets small verified programs run inside the kernel on events such as syscall
entry and exit.

The observer is then used to compare the workloads and IPC mechanisms and to
explain the differences.

## Repository layout

```text
├── MODULE.bazel               # Bazel workspace
├── market-data/               # market data feed (producer -> consumer)
├── cpu-intensive/             # consumer does heavy Collatz computation
├── io-intensive/              # many small I/O operations
├── example/                   # minimal eBPF syscall counter
├── observer/
│   ├── observer.bpf.c         # kernel side (eBPF programs and maps)
│   ├── main.c                 # user side (load, attach, read, print JSON)
│   ├── observer.h             # types shared by both sides
│   └── BUILD.bazel
├── run.sh                     # build + run one workload with the observer
├── submission.sh              # compile/run wrapper that preserves results/
├── verify.sh                  # static checks and optional live smoke test
├── improve_data.sh            # optional long-feed measurement helper
├── gui/                       # Tkinter dashboard for the 18 scenarios
├── results/                   # committed one-JSON-object-per-second samples
├── artifacts/                 # runtime snapshots, separate from results/
├── scripts/plot_results.py    # PNG/SVG plots from results/*.json
├── plots/                     # generated charts and index.html
└── REPORT.md                  # analysis, bonus evidence and limitations
```

Each workload has three variants (`shm`, `unix-sock`, `net-sock`), each with a
producer and a consumer. In `market-data/`, the producer reads `updates.txt`,
sends each update to the consumer, and the consumer stores the latest price per
symbol in a hashmap. See [market-data/README.md](market-data/README.md) for
details.

## How the observer works

```text
 user space                          kernel space
 ┌──────────────┐   load/attach     ┌─────────────────────────────┐
 │   observer   │ ────────────────► │ sys_enter / sys_exit        │
 │   (main.c)   │                   │ tracepoints (observer.bpf.c)│
 │              │ ◄──────────────── │   updates BPF maps          │
 └──────────────┘   read maps / 1s  └─────────────────────────────┘
```

* `observer.bpf.c` runs in the kernel on syscall and scheduler events for the
  target process and updates BPF maps.
* `main.c` sums the per-CPU maps once per second, computes the interval delta
  and prints one JSON line.
* The required path uses `sys_enter`, `sys_exit` and `sched_process_exit`.
  Optional scheduler, page-fault and migration tracepoints are attached
  independently; if one is unavailable, the observer keeps running and the
  required output remains valid.

The observer deliberately reads no `/proc` values for the metrics it reports.

## Tasks

### 0. Getting started

If this is your first eBPF program, start with [example/](example/README.md): a
small program that counts the syscalls of a process. Build it, run it, and try
the suggested changes before moving to the observer.

### 1. Syscall observer (required)

The required `TODO`s are complete:

| TODO | File | Implementation |
| ---- | ---- | -------------- |
| 1 | `observer.bpf.c` | maps a duration to one of five histogram buckets |
| 2 | `observer.bpf.c` | saves the syscall entry timestamp per thread |
| 3 | `observer.bpf.c` | computes duration, updates histogram and error counter |
| 4 | `observer.bpf.c` | removes per-thread state when a thread exits |
| 5 | `main.c` | subtracts the previous sample from the current one |
| 6 | `main.c` | reads each per-CPU map and sums all CPUs |

Expected required output (one line per second):

```json
{"timestamp":1765300000,"pid":1234,"syscall_count":5021,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[4980,35,6,0,0]}
```

Histogram buckets: `<10us`, `<100us`, `<1ms`, `<10ms`, `>=10ms`.

### 2. Analysis

The observer was run on the consumer and producer of every workload and IPC
variant. The committed data and the answers to the three analysis questions are
in [REPORT.md](REPORT.md):

1. Which IPC mechanism makes the most system calls, and why?
2. Why does the `shm` variant behave differently from the socket variants?
3. How does the histogram change between `cpu-intensive` and `io-intensive`?

### 3. Additional tasks (bonus)

The submission implements a useful subset of the bonus list. Each implemented
feature is documented in [REPORT.md](REPORT.md) with its meaning, output fields
and live evidence where available.

| Bonus area | Status |
| ---------- | ------ |
| Per-syscall breakdown and top-N slowest syscalls | Implemented |
| CPU time and CPU utilization | Implemented |
| Context switches and CPU migrations | Implemented |
| Runnable delay and off-CPU time | Implemented |
| User page faults | Implemented |
| Syscall-level I/O bytes, operations and errors | Implemented |
| Thread lifecycle counters | Implemented |
| Ring buffer for slow syscalls | Implemented |
| CLI interval/duration/output/threshold and `-v`/`-q` | Implemented |
| Result plotting (PNG with SVG fallback) | Implemented |
| Interactive dashboard with 18-scenario selection and run controls | Implemented |
| RSS, minor/major fault split, block I/O latency, per-resource I/O, stack traces | Not implemented |
| Multi-process trees, observer-overhead measurement, application metrics, tool comparison, new scenarios | Not implemented |

The 18 committed result files include these optional fields.
[REPORT.md](REPORT.md) also shows a short live run on the default input.

## Building and running

The project targets the course Ubuntu VM and was built and verified with Bazel
9.3.3. The VM does not ship the eBPF toolchain or Bazel, so install them once.

### Setup

1. Install the compiler, `libbpf` and `bpftool`:

   ```console
   sudo apt update
   sudo apt install -y build-essential clang llvm libbpf-dev bpftool
   ```

   `clang` compiles the kernel side to BPF bytecode, `bpftool` generates
   `vmlinux.h` and the skeleton headers, and `libbpf-dev` provides the library
   used by the user side.

2. Install Bazel through [Bazelisk](https://github.com/bazelbuild/bazelisk):

   ```console
   ARCH=$(dpkg --print-architecture)    # amd64, or arm64 on Apple Silicon
   sudo curl -fL -o /usr/local/bin/bazel \
       "https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-$ARCH"
   sudo chmod +x /usr/local/bin/bazel
   ```

3. Check that everything is in place:

   ```console
   bazel version
   clang --version
   sudo bpftool version
   ls /sys/kernel/btf/vmlinux    # the kernel must expose BTF type information
   ```

4. Optional, for the dashboard: install Tkinter and matplotlib.

   ```console
   sudo apt install -y python3-tk python3-matplotlib
   ```

### Build, run and verify

Build everything from the directory holding `MODULE.bazel`:

```console
bazel build //...
```

Run a workload together with the observer:

```console
./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]
```

`run.sh` builds the workspace, starts the producer and consumer in the variant
directory, attaches the observer to the chosen PID and writes one JSON object per
second to `results/<workload>-<ipc>-<role>.json`. Set
`RESULTS_DIR=/path/to/output` to write somewhere else.

Run the checks:

```console
./verify.sh
```

For the privileged runtime smoke test, authenticate once and run the script as
your normal user:

```console
sudo -v
./verify.sh --live
```

Do **not** prefix `run.sh` or `verify.sh` with `sudo`. They elevate only the
observer when needed; running Bazel as root can make it follow user-owned
`bazel-*` symlinks and fail to load external repositories.

The optional long-feed helper regenerates all 18 results and temporarily scales
the market-data input before restoring it:

```console
bash improve_data.sh
python3 scripts/plot_results.py --format png
```

`improve_data.sh` is a measurement helper, not part of the required runtime. The
tracked workload sources and the shipped `market-data/updates.txt` are unchanged
in the submitted tree.

The observer also accepts `--interval`, `--duration`, `--output`,
`--slow-threshold-us`, `-v` and `-q`; `./observer PID` remains the default
1-second/stdout/Ctrl-C mode. Generate plots with:

```console
python3 scripts/plot_results.py --format png   # or --format svg
```

You can also run the binaries by hand. The producer must start first and input
files are opened relative to the variant directory:

```console
cd market-data/shm/
../../bazel-bin/market-data/md-shm-producer &
../../bazel-bin/market-data/md-shm-consumer &
sudo ../../bazel-bin/observer/observer $(pgrep -n md-shm-consumer)
```

Useful targets:

| Workload | Targets |
| -------- | ------- |
| market-data | `md-{shm,unix,net}-{producer,consumer}` |
| cpu-intensive | `cpuint-{shm,unix,net}-{producer,consumer}` |
| io-intensive | `io-{shm,unix,net}-{producer,consumer}` |

### Dashboard GUI

The optional dashboard is a dark-themed Tkinter application:

```console
sudo -v          # cache the observer's privilege, then run as your user
python3 gui/observer_gui.py
```

It loads the 18 committed `results/*.json` files and provides:

* a scenario selector for every workload/IPC/role combination;
* dashboard, scheduler/wait, and I/O/page-fault/slow-event tabs;
* a summary tab with totals, missing bonus fields and the exact run command;
* buttons to run a scenario, copy the command, run `verify.sh`, regenerate the
  plots, and open `plots/index.html` or `results/`.

The dashboard only reads the JSON it is given and does not invent missing
fields. The committed results contain the bonus fields, so all panels have data.
Start the GUI as your normal user; the observer is the only component that needs
root.

### Submission runner and preserved artifacts

`submission.sh` is the build-and-run entry point used for a demonstration. It
compiles the project, snapshots the committed `results/` into
`artifacts/committed-results/`, and writes the new JSON/log to
`artifacts/runs/<timestamp>/`. The submitted `results/` tree is not modified:

```console
sudo -v
./submission.sh io-intensive net producer
```

The generated `artifacts/committed-results/` and `artifacts/runs/` directories
are intentionally untracked; `artifacts/README.md` explains the layout.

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

## Submission package

Team 9 archive name: **`9_Egor_Vladislav.zip`**. The archive contains the code
hierarchy, `README.md`, `REPORT.md`, all 18 committed `results/*.json` files, the
dashboard under `gui/`, plots, and the build/run scripts (`run.sh`,
`submission.sh`, `verify.sh`). The report documents the LLM-assisted workflow,
the GUI feature, measurement method, analysis and limitations.

## Grading

| Part | Points |
| ---- | ------ |
| Syscall observer (TODO 1-6) | 50 |
| Analysis (`REPORT.md`) | 30 |
| Code quality | 10 |
| Additional tasks (bonus) | up to 30 |

## Evaluation

There is no automatic checker: captured events depend on the kernel, the VM and
the system load. The solution is evaluated based on:

* the `results/*.json` files generated with `run.sh`,
* the explanations in `REPORT.md`,
* a short presentation of the observer.

## Restrictions and compliance

* The observer is written in C and uses eBPF and `libbpf`.
* The observer does not read `/proc` for metrics that can be collected with eBPF.
* The workload source code is unmodified. The optional long-feed helper writes a
  temporary larger `market-data/updates.txt` for measurement and restores the
  original file on exit; the submitted `updates.txt` is the shipped 100-line
  input.
* The committed results contain the required JSON fields and the optional bonus
  fields.

## Resources

* [What is eBPF?](https://ebpf.io/what-is-ebpf/)
* [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap) - minimal eBPF examples
* [BPF map types](https://docs.kernel.org/bpf/maps.html)
* [Tracepoints list](https://docs.kernel.org/trace/events.html): `sudo cat /sys/kernel/tracing/available_events`
