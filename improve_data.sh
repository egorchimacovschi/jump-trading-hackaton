#!/bin/bash
# Regenerate all 18 result files with run.sh.
#
#   * market-data uses a temporarily scaled 8,000,000-line feed (restored on
#     exit) so the observer sees a steady state;
#   * cpu-intensive / io-intensive runs are capped with MAX_RUN_SECONDS=10
#     because some variants run for minutes;
#   * run.sh attaches the observer before the observed process executes, so
#     short workloads and startup syscalls are captured.
#
# Usage: bash improve_data.sh
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

orig=/tmp/opencode/updates.orig
mkdir -p "$(dirname "$orig")"

# Use the committed input, not a possibly-modified working-tree copy.
git show HEAD:market-data/updates.txt > "$orig"

restore() {
	cp "$orig" "$root/market-data/updates.txt"
	echo
	echo "Restored market-data/updates.txt ($(wc -l < "$root/market-data/updates.txt") lines)."
	git -C "$root" status --short -- market-data/updates.txt || true
}
trap restore EXIT
trap 'exit 130' INT TERM

# Repeat the 100-line feed 80,000x. At ~1.3-1.8 s per 1M lines this gives
# roughly 10-15 s per run, enough for several 1 s observer samples.
python3 - "$orig" "$root/market-data/updates.txt" <<'PY'
import sys
data = open(sys.argv[1], 'rb').read()
with open(sys.argv[2], 'wb') as f:
    f.write(data * 80000)
PY
echo "Generated $(wc -l < market-data/updates.txt) lines ($(du -h market-data/updates.txt | cut -f1))."

# Keep the previous results in case a re-run is interrupted or fails.
backup_dir=/tmp/opencode/results-backup-$(date +%Y%m%d-%H%M%S)
mkdir -p "$backup_dir"
if compgen -G "results/*.json" > /dev/null; then
	cp results/*.json "$backup_dir"/
fi
echo "Backed up existing results to $backup_dir"

# Authenticate once so the per-run `sudo -v` inside run.sh is a no-op.
if [ "$(id -u)" -ne 0 ]; then
	sudo -v
fi

fail=0
run() {
	local workload=$1 ipc=$2 role=$3 max=$4

	echo
	echo "=== $workload $ipc $role (MAX_RUN_SECONDS=$max) ==="
	if ! MAX_RUN_SECONDS=$max bash "$root/run.sh" "$workload" "$ipc" "$role"; then
		echo "FAILED: $workload $ipc $role" >&2
		fail=1
	fi
}

for ipc in shm unix net; do
	run market-data "$ipc" consumer 60
	run market-data "$ipc" producer 60
done
for workload in cpu-intensive io-intensive; do
	for ipc in shm unix net; do
		run "$workload" "$ipc" consumer 10
		run "$workload" "$ipc" producer 10
	done
done

echo
echo "Summary:"
samples_total=0
active_total=0
for f in results/*.json; do
	samples=$(wc -l < "$f")
	active=$(grep -c '"syscall_count":[1-9]' "$f" || true)
	samples_total=$((samples_total + samples))
	active_total=$((active_total + active))
	printf '  %-44s %4s samples %4s active\n' "$f" "$samples" "$active"
	if [ "$active" -eq 0 ]; then
		echo "  ERROR: $f has no active intervals" >&2
		fail=1
	fi
done
echo "Total: $samples_total samples, $active_total active intervals"
exit "$fail"
