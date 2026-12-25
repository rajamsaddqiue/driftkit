#!/usr/bin/env sh
# Optional deterministic drift-guard pre-commit hook (enforces checks outside LLM context).
# Install: cp shared/hooks/pre-commit.sh /path/to/repo/.git/hooks/pre-commit && chmod +x /path/to/repo/.git/hooks/pre-commit

set -eu

GUARD_SCRIPT=""
if [ -n "${DRIFTKIT_DIR:-}" ] && [ -f "$DRIFTKIT_DIR/scripts/preflight_guard.py" ]; then
  GUARD_SCRIPT="$DRIFTKIT_DIR/scripts/preflight_guard.py"
else
  for candidate in \
    ".agents/skills/drift-guard/scripts/preflight_guard.py" \
    "$HOME/.gemini/config/skills/drift-guard/scripts/preflight_guard.py" \
    "$HOME/.claude/skills/drift-guard/scripts/preflight_guard.py"; do
    if [ -f "$candidate" ]; then
      GUARD_SCRIPT="$candidate"
      break
    fi
  done
fi

if [ -z "$GUARD_SCRIPT" ]; then
  echo "[drift-guard hook] ERROR: preflight_guard.py not found (set DRIFTKIT_DIR or DRIFTKIT_ALLOW_MISSING=1 to bypass)" >&2
  if [ "${DRIFTKIT_ALLOW_MISSING:-0}" = "1" ]; then
    exit 0
  fi
  exit 1
fi

PYTHON_BIN="python3"
if ! command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

OUT_FILE="${TMPDIR:-/tmp}/driftkit-guard-$$.json"
trap 'rm -f "$OUT_FILE"' EXIT

"$PYTHON_BIN" "$GUARD_SCRIPT" . --staged --out "$OUT_FILE"
