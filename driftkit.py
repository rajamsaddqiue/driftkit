#!/usr/bin/env python3
"""Unified zero-dependency CLI runner for driftkit scanners."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCANNERS: dict[str, tuple[str, str]] = {
    "guard": ("skills/drift-guard/scripts/preflight_guard.py", "guard-index.json"),
    "core": ("skills/drift-core/scripts/discover_core.py", "core-index.json"),
    "sync": ("skills/drift-sync/scripts/diff_backend_flutter.py", "sync-index.json"),
    "sec": ("skills/drift-sec/scripts/scan_security.py", "sec-index.json"),
    "ux": ("skills/drift-ux/scripts/scan_ui.py", "ux-index.json"),
}
DEFAULT_ORDER = ("core", "sync", "sec", "ux", "guard")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="driftkit",
        description="Run one or all driftkit static triage scanners into _audit/.",
    )
    parser.add_argument(
        "repo",
        nargs="?",
        default=".",
        help="Target repository path (default: current directory)",
    )
    parser.add_argument(
        "--only",
        action="append",
        choices=tuple(SCANNERS.keys()),
        default=[],
        help="Run only specific scanner(s) (repeatable; default: all)",
    )
    parser.add_argument(
        "--out-dir",
        default="_audit",
        help="Directory for JSON index outputs (default: _audit)",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="Pass --no-fail to drift-guard (exit 0 even when blocked)",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Also emit _audit/guard-index.sarif from drift-guard",
    )
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"driftkit: repository path not found: {repo}", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = repo / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    selected = args.only if args.only else list(DEFAULT_ORDER)
    worst_rc = 0
    for name in selected:
        rel_script, default_out = SCANNERS[name]
        script = ROOT / rel_script
        out_file = out_dir / default_out
        cmd = [sys.executable, str(script), str(repo), "--out", str(out_file)]
        if name == "guard":
            if args.no_fail:
                cmd.append("--no-fail")
            if args.sarif:
                cmd.extend(["--sarif-out", str(out_dir / "guard-index.sarif")])
        rc = subprocess.call(cmd)
        if rc != 0 and worst_rc == 0:
            worst_rc = rc
    return worst_rc


if __name__ == "__main__":
    raise SystemExit(main())
