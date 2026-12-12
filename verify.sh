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

for script in run.sh improve_data.sh verify.sh; do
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

# ---------------------------------------------------------------- bonus (optional)
section "Bonus features (optional, detection only)"
bonus=()
detect_bonus() { # pattern label
	if grep -Rqi --include='*.c' --include='*.h' -e "$1" observer; then
		bonus+=("$2")
	fi
}
detect_bonus 'sched_switch|sched_migrate_task|sched_wakeup' "scheduler metrics (CPU time/context switches/runnable delay)"
detect_bonus 'RINGBUF|ring_buffer' "ring buffer events"
detect_bonus 'getopt|getopt_long' "observer CLI options"
detect_bonus 'page_fault|page-fault' "page faults"
detect_bonus 'per.syscall|syscall breakdown|ctx->id|syscall_id' "per-syscall breakdown"
detect_bonus 'BPF_MAP_TYPE_HASH.*syscall|syscall_counts' "per-syscall counters"
if find . -maxdepth 3 -name '*.py' -not -path './support-code/*' -not -path './bazel-*' 2>/dev/null | grep -q .; then
	bonus+=("analysis/plotting scripts")
fi

if [ "${#bonus[@]}" -eq 0 ]; then
	info "bonus: none implemented (optional, up to 30 points)"
else
	for feature in "${bonus[@]}"; do
		info "bonus detected: $feature"
		if ! grep -Fqi "bonus" REPORT.md 2>/dev/null; then
			warn "bonus feature '$feature' is not documented in REPORT.md"
		fi
	done
	info "bonus verification is detection-only; review the feature and its REPORT.md notes manually"
fi

# ---------------------------------------------------------------- submission state
section "Submission state"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	for file in REPORT.md run.sh improve_data.sh; do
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
		observer REPORT.md run.sh improve_data.sh results)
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
