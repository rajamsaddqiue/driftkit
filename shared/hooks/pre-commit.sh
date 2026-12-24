#!/usr/bin/env sh
# Optional deterministic drift-guard pre-commit hook (enforces checks outside LLM context).
# Install: cp shared/hooks/pre-commit.sh /path/to/repo/.git/hooks/pre-commit && chmod +x /path/to/repo/.git/hooks/pre-commit

set -eu

DRIFTKIT_DIR="${DRIFTKIT_DIR:-$HOME/.gemini/config/skills/drift-guard}"
GUARD_SCRIPT="$DRIFTKIT_DIR/scripts/preflight_guard.py"

if [ ! -f "$GUARD_SCRIPT" ]; then
  echo "[drift-guard hook] scanner not found at $GUARD_SCRIPT (skipping; set DRIFTKIT_DIR)" >&2
  exit 0
fi

PYTHON_BIN="python3"
if ! command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

OUT_FILE="${TMPDIR:-/tmp}/driftkit-guard-$$.json"
trap 'rm -f "$OUT_FILE"' EXIT

"$PYTHON_BIN" "$GUARD_SCRIPT" . --staged --out "$OUT_FILE"
