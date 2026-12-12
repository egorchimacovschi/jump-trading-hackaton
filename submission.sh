#!/bin/bash
# submission.sh - compile the project and run one scenario without touching the
# submitted artefacts in results/.
#
# Usage:
#   ./submission.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]
#
# Outputs:
#   artifacts/committed-results/  byte-for-byte snapshot of results/
#   artifacts/runs/<timestamp>/   JSON and log files from this run
#
# The observer still needs root. Authenticate first with `sudo -v` and run this
# script as your normal user; do not prefix it with sudo.

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
[ $# -le 3 ] || usage

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

artifacts=$root/artifacts
snapshot=$artifacts/committed-results
stamp=$(date +%Y%m%d-%H%M%S)
run_dir=$artifacts/runs/$stamp

mkdir -p "$snapshot" "$run_dir"
cp -a "$root/results/." "$snapshot/"

echo "Compiling with Bazel..."
bazel build //...

echo "Submitted artefacts snapshot: $snapshot"
echo "New run output:               $run_dir"
RESULTS_DIR="$run_dir" "$root/run.sh" "$@"

echo
echo "Done. results/ was not modified."
echo "Committed artefacts: $snapshot"
echo "This run:            $run_dir"
