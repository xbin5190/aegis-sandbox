#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

go run ./cmd/aegis-sec --out eval/security_suite/report.json "$@"

echo ""
echo "Post-security-gate host process audit (expect 0 bwrap / worker.py / sleep 120):"
if pgrep -af 'bwrap|worker\.py|sleep 120' >/dev/null 2>&1; then
  echo "WARNING: leftover sandbox processes detected!"
  pgrep -af 'bwrap|worker\.py|sleep 120'
  exit 1
else
  echo "OK: ZERO orphan sandbox or detached sleeper processes on host."
fi
