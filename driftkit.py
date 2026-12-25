#!/usr/bin/env python3
"""Unified zero-dependency CLI runner for driftkit scanners."""

from __future__ import annotations

import argparse
import json
import shutil
import stat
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


def _init_repo(repo: Path, install_hook: bool) -> int:
    cfg_path = repo / ".driftkit.json"
    if not cfg_path.exists():
        cfg = {
            "exclude": [],
            "fail_on": ["CRITICAL", "HIGH"],
            "baseline": ".driftkit-baseline.json",
        }
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        print(f"[ok] created {cfg_path}")
    else:
        print(f"[skip] {cfg_path} already exists")

    gi_path = repo / ".gitignore"
    existing_gi = gi_path.read_text(encoding="utf-8") if gi_path.is_file() else ""
    lines = [ln.strip() for ln in existing_gi.splitlines()]
    if "_audit/" not in lines and "_audit" not in lines:
        sep = "" if not existing_gi or existing_gi.endswith("\n") else "\n"
        gi_path.write_text(existing_gi + sep + "_audit/\n", encoding="utf-8")
        print(f"[ok] added _audit/ to {gi_path}")
    else:
        print(f"[skip] _audit/ already present in {gi_path}")

    if install_hook:
        hook_src = ROOT / "shared" / "hooks" / "pre-commit.sh"
        git_hooks = repo / ".git" / "hooks"
        if not git_hooks.is_dir():
            print(f"[skip] no .git/hooks directory found in {repo}")
        elif hook_src.is_file():
            dst = git_hooks / "pre-commit"
            shutil.copy2(hook_src, dst)
            try:
                dst.chmod(dst.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
            print(f"[ok] installed pre-commit hook -> {dst}")
    return 0


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] == "init":
        p_init = argparse.ArgumentParser(prog="driftkit init", description="Initialize .driftkit.json and .gitignore entry.")
        p_init.add_argument("repo", nargs="?", default=".", help="Target repository path")
        p_init.add_argument("--install-hook", action="store_true", help="Also copy pre-commit.sh into .git/hooks/pre-commit")
        init_args = p_init.parse_args(argv[1:])
        repo = Path(init_args.repo).resolve()
        if not repo.is_dir():
            print(f"driftkit: repository path not found: {repo}", file=sys.stderr)
            return 1
        return _init_repo(repo, install_hook=init_args.install_hook)

    parser = argparse.ArgumentParser(
        prog="driftkit",
        description="Run one or all driftkit static triage scanners into _audit/ (or run `driftkit init`).",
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
        "--base",
        default="",
        help="Pass --base <ref> to drift-guard (scan only files changed since <ref>...HEAD)",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="Pass --no-fail to drift-guard (exit 0 even when blocked)",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Also emit SARIF 2.1.0 outputs from guard, sec, and ux scanners",
    )
    args = parser.parse_args(argv)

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
            if args.base:
                cmd.extend(["--base", args.base])
            if args.no_fail:
                cmd.append("--no-fail")
            if args.sarif:
                cmd.extend(["--sarif-out", str(out_dir / "guard-index.sarif")])
        elif name in {"sec", "ux"} and args.sarif:
            cmd.extend(["--sarif-out", str(out_dir / f"{name}-index.sarif")])
        rc = subprocess.call(cmd)
        if rc != 0 and worst_rc == 0:
            worst_rc = rc
    return worst_rc


if __name__ == "__main__":
    raise SystemExit(main())
