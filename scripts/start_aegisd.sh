#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

exec go run ./cmd/aegisd "$@"
