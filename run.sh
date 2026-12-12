#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer
# Output:     results/<workload>-<ipc>-<role>.json (one JSON object per line)
#
# Environment:
#   RESULTS_DIR      output directory (default: results/)
#   MAX_RUN_SECONDS  cap for the observed workload (default 30; 0 = no cap)
#   SETTLE_SECONDS   wait after the target exits before stopping the observer
#                    (default 1.2) so the final interval is emitted
#
# The observed process is launched stopped, the observer is attached, and only
# then is the process resumed.  This captures the workload from its first
# syscall even when it runs for only a few milliseconds (e.g. market-data with
# the shipped 100-line feed).

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer) ;;
*) usage ;;
esac

MAX_RUN_SECONDS=${MAX_RUN_SECONDS:-30}
SETTLE_SECONDS=${SETTLE_SECONDS:-1.2}
case $MAX_RUN_SECONDS in
'' | *[!0-9]*)
	echo "MAX_RUN_SECONDS must be a non-negative integer" >&2
	exit 1
	;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

# The observer needs root. Authenticate once, synchronously, so the background
# `sudo observer` below does not race with the password prompt and get killed
# when the script finishes before authentication completes.
if [ -n "$sudo" ]; then
	echo "Authenticating sudo (observer needs root)..." >&2
	$sudo -v
fi

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
bazel build //... >/dev/null

bin=$root/bazel-bin
RESULTS_DIR=${RESULTS_DIR:-$root/results}
case $RESULTS_DIR in
/*) ;;
*) RESULTS_DIR=$root/$RESULTS_DIR ;;
esac
out=$RESULTS_DIR/$workload-$ipc-$role.json
log=$RESULTS_DIR/$workload-$ipc-$role.log
mkdir -p "$RESULTS_DIR"

pids=()
observer_pid=
started_pid=
observed=
other=
producer=
consumer=

start_stopped() {
	bash -c 'kill -STOP $$; exec "$@"' _ "$@" >/dev/null 2>&1 &
	started_pid=$!
}

start_observer() {
	if [ -n "$sudo" ]; then
		$sudo "$bin/observer/observer" "$1" >"$out" 2>"$log" &
	else
		"$bin/observer/observer" "$1" >"$out" 2>"$log" &
	fi
	observer_pid=$!
	pids+=("$observer_pid")
}

wait_for_attach() {
	local i

	for i in $(seq 1 50); do
		if grep -q "Watching PID" "$log" 2>/dev/null; then
			return 0
		fi
		if ! kill -0 "$observer_pid" 2>/dev/null; then
			return 1
		fi
		sleep 0.1
	done
	return 1
}

stop_observer() {
	local pid=$observer_pid

	[ -n "$pid" ] || return 0
	if [ -n "$sudo" ]; then
		$sudo -n kill "$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
	else
		kill "$pid" 2>/dev/null || true
	fi
	wait "$pid" 2>/dev/null || true
	observer_pid=
}

# Wait for a PID, killing it after LIMIT seconds (0 = wait forever).
# The sleeper is a direct child, so it can always be reaped; no orphaned
# background timer is left behind to signal a recycled PID later.
wait_pid_timeout() {
	local pid=$1
	local limit=$2
	local sleeper

	[ -n "$pid" ] || return 0
	if [ "$limit" -le 0 ]; then
		wait "$pid" 2>/dev/null || true
		return 0
	fi

	sleep "$limit" &
	sleeper=$!
	pids+=("$sleeper")
	wait -n "$pid" "$sleeper" 2>/dev/null || true

	if kill -0 "$sleeper" 2>/dev/null; then
		# The target exited first; stop and reap the timer.
		kill "$sleeper" 2>/dev/null || true
		wait "$sleeper" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	else
		# The timer expired; terminate the target and reap it.
		wait "$sleeper" 2>/dev/null || true
		kill -CONT "$pid" 2>/dev/null || true
		kill -TERM "$pid" 2>/dev/null || true
		sleep 1
		kill -KILL "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
}

cleanup() {
	local p

	if [ -n "$observer_pid" ]; then
		if [ -n "$sudo" ]; then
			$sudo -n kill "$observer_pid" 2>/dev/null || kill "$observer_pid" 2>/dev/null || true
		else
			kill "$observer_pid" 2>/dev/null || true
		fi
	fi

	for p in "${pids[@]:-}"; do
		[ -n "$p" ] || continue
		kill -CONT "$p" 2>/dev/null || true
	done

	if [ "${#pids[@]}" -gt 0 ]; then
		if [ -n "$sudo" ]; then
			$sudo -n kill "${pids[@]}" 2>/dev/null || kill "${pids[@]}" 2>/dev/null || true
		else
			kill "${pids[@]}" 2>/dev/null || true
		fi
	fi

	sleep 0.2
	for p in "${pids[@]:-}"; do
		[ -n "$p" ] || continue
		if [ -n "$sudo" ]; then
			$sudo -n kill -KILL "$p" 2>/dev/null || kill -KILL "$p" 2>/dev/null || true
		else
			kill -KILL "$p" 2>/dev/null || true
		fi
	done
	wait 2>/dev/null || true
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"

# Remove artifacts an interrupted previous run may have left behind.
rm -f /dev/shm/shm-object-name /tmp/producer_consumer.sock 2>/dev/null || true

if [ "$role" = producer ]; then
	start_stopped "$bin/$workload/$prefix-$ipc-producer"
	producer=$started_pid
	pids+=("$producer")
	observed=$producer

	start_observer "$observed"
	if ! wait_for_attach; then
		echo "Observer failed to attach (see $log):" >&2
		if [ -s "$log" ]; then
			cat "$log" >&2
		fi
		exit 1
	fi
	kill -CONT "$observed" 2>/dev/null || true

	# Give the producer time to create the IPC object or block in accept().
	sleep 0.3
	"$bin/$workload/$prefix-$ipc-consumer" >/dev/null 2>&1 &
	consumer=$!
	pids+=("$consumer")
	other=$consumer
else
	"$bin/$workload/$prefix-$ipc-producer" >/dev/null 2>&1 &
	producer=$!
	pids+=("$producer")

	# Give the producer time to create the IPC object or block in accept().
	sleep 0.3
	start_stopped "$bin/$workload/$prefix-$ipc-consumer"
	consumer=$started_pid
	pids+=("$consumer")
	observed=$consumer

	start_observer "$observed"
	if ! wait_for_attach; then
		echo "Observer failed to attach (see $log):" >&2
		if [ -s "$log" ]; then
			cat "$log" >&2
		fi
		exit 1
	fi
	kill -CONT "$observed" 2>/dev/null || true
	other=$producer
fi

# Wait for the observed process (bounded), let the observer emit the final
# interval, then stop the observer.  The peer process is reaped afterwards.
wait_pid_timeout "$observed" "$MAX_RUN_SECONDS"
sleep "$SETTLE_SECONDS"
stop_observer
wait_pid_timeout "$other" "$MAX_RUN_SECONDS"

samples=$(wc -l <"$out" 2>/dev/null || echo 0)
active=$(grep -c '"syscall_count":[1-9]' "$out" 2>/dev/null || true)
active=${active:-0}

echo "Observer output: $out ($samples samples, $active active)"
if [ "$samples" -eq 0 ]; then
	echo "Observer produced no samples. Diagnostics ($log):" >&2
	if [ -s "$log" ]; then
		cat "$log" >&2
	fi
	exit 2
fi
if [ "$active" -eq 0 ]; then
	echo "ERROR: no interval had syscall_count > 0 (all-zero output)." >&2
	echo "Diagnostics ($log):" >&2
	if [ -s "$log" ]; then
		cat "$log" >&2
	fi
	exit 3
fi
