#!/bin/bash
# verify.sh - completeness check for the eBPF Market Data Observer.
#
# Usage:
#   ./verify.sh          # static checks + validate committed/collected results
#   ./verify.sh --live   # additionally run one real scenario (needs root/sudo)
#
# Exit code: 0 when all required checks pass (warnings are allowed), 1 otherwise.
# Bonus features are detected and reported, but they are optional and never fail
# the required suite.

set -uo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT" || exit 1

LIVE=0
for arg in "$@"; do
	case $arg in
	--live) LIVE=1 ;;
	-h | --help)
		sed -n '2,12p' "$0"
		exit 0
		;;
	*)
		printf 'Unknown option: %s\n' "$arg" >&2
		exit 2
		;;
	esac
done

PASS=0
FAIL=0
WARN=0
INFO=0

pass() { printf 'PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
warn() { printf 'WARN  %s\n' "$*"; WARN=$((WARN + 1)); }
info() { printf 'INFO  %s\n' "$*"; INFO=$((INFO + 1)); }
section() { printf '\n== %s ==\n' "$*"; }

check_fixed() { # pattern file description
	if grep -Fq "$1" "$2" 2>/dev/null; then
		pass "$3"
	else
		fail "$3 (missing '$1' in $2)"
	fi
}

# ---------------------------------------------------------------- build
section "Build"
if command -v bazel >/dev/null 2>&1; then
	build_log=$(mktemp)
	if bazel build //... >"$build_log" 2>&1; then
		pass "bazel build //..."
	else
		fail "bazel build //..."
		tail -n 20 "$build_log"
	fi
	rm -f "$build_log"
else
	fail "bazel is not installed"
fi

if [ -x bazel-bin/observer/observer ]; then
	pass "observer binary exists"
else
	fail "observer binary missing (bazel-bin/observer/observer)"
fi

# ---------------------------------------------------------------- observer code
section "Observer implementation (TODO 1-6)"
check_fixed 'duration_bucket' observer/observer.bpf.c "TODO 1: duration -> histogram bucket"
check_fixed 'SEC("tracepoint/raw_syscalls/sys_enter")' observer/observer.bpf.c "TODO 2: sys_enter tracepoint"
check_fixed 'bpf_map_update_elem(&syscall_start' observer/observer.bpf.c "TODO 2: stores entry timestamp per thread"
check_fixed 'SEC("tracepoint/raw_syscalls/sys_exit")' observer/observer.bpf.c "TODO 3: sys_exit tracepoint"
check_fixed 'duration_hist' observer/observer.bpf.c "TODO 3: updates duration histogram"
check_fixed 'ctx->ret < 0' observer/observer.bpf.c "TODO 3: counts failed syscalls"
check_fixed 'SEC("tracepoint/sched/sched_process_exit")' observer/observer.bpf.c "TODO 4: thread-exit tracepoint"
check_fixed 'bpf_map_delete_elem(&syscall_start' observer/observer.bpf.c "TODO 4: cleans per-thread state"
check_fixed 'stats_sub' observer/main.c "TODO 5: interval difference"
check_fixed 'bpf_map__lookup_elem' observer/main.c "TODO 6: reads per-CPU map"
check_fixed 'BPF_MAP_TYPE_PERCPU_ARRAY' observer/observer.bpf.c "TODO 6: per-CPU stats map"

if grep -Eq 'SYSCALL_HIST_BUCKETS[[:space:]]+5' observer/observer.h; then
	pass "histogram has 5 buckets"
else
	fail "histogram must have 5 buckets"
fi

if grep -n 'TODO' observer/*.c observer/*.h >/dev/null 2>&1; then
	fail "unresolved TODO markers in observer sources"
	grep -n 'TODO' observer/*.c observer/*.h || true
else
	pass "no unresolved TODO markers"
fi

if grep -n '/proc' observer/*.c observer/*.h >/dev/null 2>&1; then
	fail "observer reads /proc (forbidden for eBPF-collectable metrics)"
else
	pass "observer does not read /proc"
fi

check_fixed '#include <bpf/libbpf.h>' observer/main.c "user side links against libbpf"

# ---------------------------------------------------------------- style
section "Code quality"
if command -v clang-format >/dev/null 2>&1; then
	if clang-format --dry-run --Werror observer/*.c observer/*.h >/tmp/verify-cf.out 2>&1; then
		pass "clang-format is clean"
	else
		fail "clang-format violations (run: clang-format -i observer/*.c observer/*.h)"
		head -n 10 /tmp/verify-cf.out
	fi
	rm -f /tmp/verify-cf.out
else
	warn "clang-format not installed; formatting not checked"
fi

for script in run.sh improve_data.sh verify.sh submission.sh; do
	if [ -f "$script" ]; then
		if bash -n "$script" 2>/tmp/verify-sh.out; then
			pass "bash syntax: $script"
		else
			fail "bash syntax: $script"
			cat /tmp/verify-sh.out
		fi
	fi
done
rm -f /tmp/verify-sh.out

if command -v shellcheck >/dev/null 2>&1; then
	if shellcheck run.sh improve_data.sh verify.sh >/tmp/verify-sc.out 2>&1; then
		pass "shellcheck is clean"
	else
		warn "shellcheck reported issues:"
		head -n 20 /tmp/verify-sc.out
	fi
	rm -f /tmp/verify-sc.out
else
	info "shellcheck not installed; shell lint skipped"
fi

# ---------------------------------------------------------------- GUI
section "Dashboard GUI"
if [ -f gui/observer_gui.py ]; then
	if python3 -m py_compile gui/observer_gui.py 2>/tmp/verify-gui.out; then
		pass "gui: observer_gui.py compiles"
	else
		fail "gui: observer_gui.py does not compile"
		cat /tmp/verify-gui.out
	fi
	rm -f /tmp/verify-gui.out
	for pattern in 'FigureCanvasTkAgg' 'SCENARIOS' 'field_presence'; do
		if grep -Fq "$pattern" gui/observer_gui.py; then
			pass "gui: contains $pattern"
		else
			fail "gui: missing $pattern"
		fi
	done
	if [ -f gui/README.md ]; then
		pass "gui: README.md exists"
	else
		fail "gui: README.md is missing"
	fi
else
	fail "gui: observer_gui.py is missing"
fi
if [ -x submission.sh ]; then
	pass "submission: build-and-run script is executable"
else
	fail "submission: submission.sh is missing or not executable"
fi
if grep -Fq 'RESULTS_DIR' run.sh && grep -Fq 'RESULTS_DIR' submission.sh; then
	pass "submission: run outputs can be redirected away from results/"
else
	fail "submission: RESULTS_DIR redirection is missing"
fi

# ---------------------------------------------------------------- workload integrity
section "Workload integrity"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	changed=$(git status --porcelain --untracked-files=all -- \
		market-data cpu-intensive io-intensive example)
	if [ -z "$changed" ]; then
		pass "workload sources are unmodified"
	else
		fail "workload sources/directories were modified:"
		printf '%s\n' "$changed"
	fi
else
	info "not a git repository; workload integrity not checked"
fi

# ---------------------------------------------------------------- results
section "Collected results"
if command -v python3 >/dev/null 2>&1; then
	while IFS='|' read -r level message; do
		[ -z "${level:-}" ] && continue
		case $level in
		PASS) pass "$message" ;;
		FAIL) fail "$message" ;;
		WARN) warn "$message" ;;
		INFO) info "$message" ;;
		esac
	done < <(python3 - <<'PY'
import glob, json, os

workloads = ["market-data", "cpu-intensive", "io-intensive"]
ipcs = ["shm", "unix", "net"]
roles = ["consumer", "producer"]
expected = [f"{w}-{i}-{r}.json" for w in workloads for i in ipcs for r in roles]
required = {"timestamp", "pid", "syscall_count", "syscall_errors",
            "unmatched_exits", "start_failures", "syscall_duration_histogram"}

missing, invalid, zero_only = [], [], []
valid = total = active_total = 0
start_failures = unmatched = 0

for name in expected:
    path = os.path.join("results", name)
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        missing.append(name)
        continue
    rows, error = [], None
    try:
        with open(path, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception as exc:
                    error = f"line {lineno}: invalid JSON ({exc})"
                    break
                missing_keys = required - set(obj)
                if missing_keys:
                    error = f"line {lineno}: missing keys {sorted(missing_keys)}"
                    break
                hist = obj.get("syscall_duration_histogram")
                if not isinstance(hist, list) or len(hist) != 5:
                    error = f"line {lineno}: histogram must have 5 buckets"
                    break
                if sum(hist) != obj.get("syscall_count"):
                    error = f"line {lineno}: histogram sum != syscall_count"
                    break
                rows.append(obj)
    except OSError as exc:
        error = str(exc)
    if error:
        invalid.append(f"{name}: {error}")
        continue
    active = sum(1 for row in rows if row["syscall_count"] > 0)
    total += len(rows)
    active_total += active
    start_failures += sum(row["start_failures"] for row in rows)
    unmatched += sum(row["unmatched_exits"] for row in rows)
    if active == 0:
        zero_only.append(name)
    valid += 1

for name in missing:
    print(f"FAIL|results: missing or empty {name}")
for item in invalid:
    print(f"FAIL|results: {item}")
if valid:
    print(f"PASS|results: {valid}/{len(expected)} expected files are valid JSONL with the required schema")
if total:
    print(f"INFO|results: {total} samples, {active_total} active; unmatched_exits={unmatched}, start_failures={start_failures}")
if start_failures:
    print("WARN|results: start_failures > 0")
if zero_only:
    print("WARN|results: all-zero files (must be explained in REPORT.md): " + ", ".join(zero_only))
extra = sorted(set(os.path.basename(p) for p in glob.glob("results/*.json")) - set(expected))
if extra:
    print("INFO|results: extra JSON files not in the expected matrix: " + ", ".join(extra))
PY
	)
else
	warn "python3 not installed; results schema not checked"
fi

# ---------------------------------------------------------------- report
section "REPORT.md"
if [ -f REPORT.md ]; then
	pass "REPORT.md exists"
	check_report() {
		if grep -Fqi "$1" REPORT.md; then
			pass "REPORT: $2"
		else
			fail "REPORT: $2"
		fi
	}
	check_report_re() {
		if grep -Eqi "$1" REPORT.md; then
			pass "REPORT: $2"
		else
			fail "REPORT: $2"
		fi
	}
	check_report "Which IPC mechanism makes the most system calls" "answers the IPC/syscall question"
	check_report_re 'why does the .?shm.? variant behave differently' "answers the shm question"
	check_report "How does the histogram change between" "answers the histogram question"
	check_report "Team 9" "identifies team 9"
	check_report_re 'GUI|dashboard' "documents the dashboard feature"
	check_report_re 'LLM' "documents LLM assistance"
	check_report "submission.sh" "documents the submission runner"
	if grep -Fq "results/" REPORT.md; then
		pass "REPORT references results/"
	else
		warn "REPORT does not reference results/"
	fi
	if grep -Fqi "limitation" REPORT.md; then
		pass "REPORT states limitations"
	else
		warn "REPORT does not state limitations"
	fi
else
	fail "REPORT.md is missing"
fi

# ---------------------------------------------------------------- bonus
section "Bonus features (static validation; live evidence needs root)"
bonus_missing=0
check_bonus_re() { # pattern description file...
	local pattern=$1 description=$2
	shift 2
	if grep -Eq -- "$pattern" "$@" 2>/dev/null; then
		pass "bonus: $description"
	else
		warn "bonus: $description (not found)"
		bonus_missing=$((bonus_missing + 1))
	fi
}
check_bonus_report() { # pattern description
	if grep -Eqi -- "$1" REPORT.md 2>/dev/null; then
		pass "bonus report: $2"
	else
		warn "bonus report: $2 (missing from REPORT.md)"
		bonus_missing=$((bonus_missing + 1))
	fi
}

check_bonus_re 'syscalls_by_name' "per-syscall JSON breakdown" observer/main.c
check_bonus_re 'top_syscalls' "top-N slowest syscalls" observer/main.c
check_bonus_re 'syscall_counts' "per-syscall per-CPU counters" observer/observer.bpf.c
check_bonus_re 'sched_switch' "scheduler switch accounting" observer/observer.bpf.c
check_bonus_re 'sched_migrate_task' "CPU migration accounting" observer/observer.bpf.c
check_bonus_re 'sched_wakeup' "runnable-delay accounting" observer/observer.bpf.c
check_bonus_re 'sched_process_fork' "thread lifecycle: starts" observer/observer.bpf.c
check_bonus_re 'cpu_time_ms' "CPU time JSON field" observer/main.c
check_bonus_re 'cpu_percent' "CPU utilization JSON field" observer/main.c
check_bonus_re 'context_switches' "context-switch JSON field" observer/main.c
check_bonus_re 'cpu_migrations' "CPU-migration JSON field" observer/main.c
check_bonus_re 'runnable_delay_ms' "runnable-delay JSON field" observer/main.c
check_bonus_re 'off_cpu_ms' "off-CPU JSON field" observer/main.c
check_bonus_re 'thread_starts' "thread-start JSON field" observer/main.c
check_bonus_re 'thread_exits' "thread-exit JSON field" observer/main.c
check_bonus_re 'page_fault_user' "user page-fault tracepoint" observer/observer.bpf.c
check_bonus_re 'page_faults' "page-fault JSON field" observer/main.c
check_bonus_re 'read_bytes|write_bytes' "I/O byte accounting" observer/main.c
check_bonus_re 'io_operations|io_errors' "I/O operation/error accounting" observer/main.c
check_bonus_re 'BPF_MAP_TYPE_RINGBUF' "ring-buffer map" observer/observer.bpf.c
check_bonus_re 'bpf_ringbuf_submit' "slow-syscall events" observer/observer.bpf.c
check_bonus_re 'slow_events' "slow-events JSON field" observer/main.c
check_bonus_re 'getopt_long' "long CLI options" observer/main.c
check_bonus_re 'slow-threshold-us' "slow-threshold CLI option" observer/main.c
check_bonus_re '--interval|--duration|--output' "interval/duration/output CLI options" observer/main.c

if [ -x scripts/plot_results.py ]; then
	pass "bonus: plotting script is executable"
else
	warn "bonus: scripts/plot_results.py is missing or not executable"
	bonus_missing=$((bonus_missing + 1))
fi
if grep -Fq 'matplotlib' scripts/plot_results.py 2>/dev/null; then
	pass "bonus: matplotlib plotting path"
else
	warn "bonus: matplotlib plotting path missing"
	bonus_missing=$((bonus_missing + 1))
fi
if grep -Fq 'svg' scripts/plot_results.py 2>/dev/null; then
	pass "bonus: dependency-free SVG fallback"
else
	warn "bonus: SVG fallback missing"
	bonus_missing=$((bonus_missing + 1))
fi
if [ -f plots/index.html ]; then
	pass "bonus: generated plots/index.html exists"
else
	warn "bonus: plots/index.html is missing"
	bonus_missing=$((bonus_missing + 1))
fi
plot_pngs=$(find plots -maxdepth 1 -name '*-plots.png' 2>/dev/null | wc -l | tr -d ' ')
if [ "${plot_pngs:-0}" -ge 18 ]; then
	pass "bonus: ${plot_pngs} generated result PNGs"
else
	warn "bonus: only ${plot_pngs:-0}/18 result PNGs generated"
	bonus_missing=$((bonus_missing + 1))
fi

check_bonus_report '## Bonus features' "bonus section exists"
check_bonus_report 'syscalls_by_name' "per-syscall breakdown documented"
check_bonus_report 'cpu_time_ms' "CPU/time fields documented"
check_bonus_report 'runnable_delay_ms' "runnable/off-CPU fields documented"
check_bonus_report 'page_faults' "page faults documented"
check_bonus_report 'slow_events' "ring-buffer events documented"
check_bonus_report 'plot_results.py' "plotting workflow documented"
check_bonus_report 'committed results (predate|lack)' "no-bonus-results limitation documented"
check_bonus_report 'sudo' "privileged reproduction commands documented"

if grep -Rq '"syscalls_by_name"' results/*.json 2>/dev/null; then
	pass "bonus: committed results contain per-syscall fields"
else
	info "bonus: committed results predate the optional fields (no privileged regeneration here)"
fi
if [ "$bonus_missing" -eq 0 ]; then
	info "bonus: all static checks passed; live runtime validation is still required"
else
	info "bonus: $bonus_missing optional static check(s) missing; required suite is unaffected"
fi

# ---------------------------------------------------------------- submission state
section "Submission state"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	for file in README.md REPORT.md run.sh submission.sh improve_data.sh \
		scripts/plot_results.py plots/index.html gui/observer_gui.py \
		gui/README.md artifacts/README.md; do
		if git ls-files --error-unmatch "$file" >/dev/null 2>&1; then
			pass "tracked: $file"
		else
			fail "not committed: $file"
		fi
	done
	tracked_results=$(git ls-files 'results/*.json' | wc -l | tr -d ' ')
	if [ "$tracked_results" -eq 18 ]; then
		pass "18 result files are committed"
	else
		fail "committed result files: $tracked_results/18"
	fi
	tracked_logs=$(git ls-files 'results/*.log' | wc -l | tr -d ' ')
	if [ "$tracked_logs" -eq 0 ]; then
		pass "no result logs are committed"
	else
		warn "$tracked_logs result log file(s) are committed"
	fi
	dirty=$(git status --porcelain --untracked-files=all -- \
		observer README.md REPORT.md run.sh submission.sh improve_data.sh \
		results scripts plots verify.sh gui artifacts/README.md)
	if [ -z "$dirty" ]; then
		pass "required deliverables are committed"
	else
		fail "required deliverables have uncommitted changes:"
		printf '%s\n' "$dirty"
	fi
else
	info "not a git repository; submission state not checked"
fi

# ---------------------------------------------------------------- live smoke test
if [ "$LIVE" -eq 1 ]; then
	section "Live smoke test"
	can_run=0
	if [ "$(id -u)" -eq 0 ]; then
		can_run=1
	elif sudo -n true 2>/dev/null; then
		can_run=1
	fi
	if [ "$can_run" -eq 1 ]; then
		result=results/io-intensive-net-producer.json
		backup=""
		if [ -f "$result" ]; then
			backup=$(mktemp)
			cp "$result" "$backup"
		fi
		live_log=$(mktemp)
		if timeout 90 ./run.sh io-intensive net producer >"$live_log" 2>&1; then
			if grep -Eq '"syscall_count":[1-9]' "$result"; then
				pass "live run: io-intensive net producer produced active samples"
			else
				fail "live run: no active samples captured"
			fi
		else
			fail "live run failed or timed out"
			tail -n 20 "$live_log"
		fi
		if [ -n "$backup" ]; then
			cp "$backup" "$result"
			rm -f "$backup"
		else
			rm -f "$result"
		fi
		rm -f "$live_log"
	else
		info "live test skipped: run 'sudo -v' first, or run as root"
	fi
fi

# ---------------------------------------------------------------- summary
section "Summary"
printf 'PASS=%d  WARN=%d  FAIL=%d\n' "$PASS" "$WARN" "$FAIL"
if [ "$FAIL" -eq 0 ]; then
	printf 'RESULT: project satisfies the required checks.\n'
	exit 0
fi
printf 'RESULT: %d required check(s) failed; see FAIL lines above.\n' "$FAIL"
exit 1
