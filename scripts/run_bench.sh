#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "Running aegis-bench (Cold Start vs Warm Pool vs High-Concurrency Throughput)..."
go run ./cmd/aegis-bench --out eval/bench_report.json "$@"

echo ""
echo "Post-benchmark host process check (expect 0 bwrap / worker.py):"
if pgrep -af 'bwrap|worker\.py' >/dev/null 2>&1; then
  echo "WARNING: leftover sandbox processes detected!"
  pgrep -af 'bwrap|worker\.py'
  exit 1
else
  echo "OK: ZERO orphan bwrap/worker processes on host."
fi
