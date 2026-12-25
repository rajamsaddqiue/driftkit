#!/usr/bin/env python3
"""Install, check, or uninstall driftkit skills in any agent skills directory."""

from __future__ import annotations

import argparse
import hashlib
import shutil
from pathlib import Path


def _tree_hash(directory: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(f for f in directory.rglob("*") if f.is_file() and "__pycache__" not in f.parts):
        h.update(p.relative_to(directory).as_posix().encode("utf-8"))
        h.update(p.read_bytes())
    return h.hexdigest()[:12]


def main() -> int:
    parser = argparse.ArgumentParser(description="Install, check, or uninstall driftkit skills.")
    parser.add_argument("--target", required=True, help="Destination skills directory (e.g. .agents/skills)")
    parser.add_argument("--skill", action="append", default=[], help="Specific skill name to act on (repeatable; default all)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing skill directories")
    parser.add_argument("--check", action="store_true", help="Compare installed copies against this repo without modifying anything")
    parser.add_argument("--uninstall", action="store_true", help="Remove selected driftkit skill(s) from target directory")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent
    skills_src = repo_root / "skills"
    shared_dir = repo_root / "shared"
    shared_files = sorted(p for p in shared_dir.iterdir() if p.is_file() and p.suffix == ".md")
    target_root = Path(args.target).expanduser().resolve()

    selected = set(args.skill)
    skill_dirs = [p for p in sorted(skills_src.iterdir()) if p.is_dir() and (not selected or p.name in selected)]
    if selected:
        missing = sorted(selected - {p.name for p in skill_dirs})
        if missing:
            raise SystemExit(f"Unknown skill(s): {', '.join(missing)}")

    if args.uninstall:
        removed = 0
        for skill_dir in skill_dirs:
            dst = target_root / skill_dir.name
            if dst.exists():
                shutil.rmtree(dst)
                print(f"[removed] {dst}")
                removed += 1
            else:
                print(f"[skip] {dst} not installed")
        print(f"Done. Removed {removed} skill(s).")
        return 0

    if args.check:
        stale = 0
        for skill_dir in skill_dirs:
            dst = target_root / skill_dir.name
            if not dst.exists():
                print(f"[missing] {skill_dir.name}")
                stale += 1
                continue
            src_ok = True
            expected_rels: set[str] = set()
            for p in sorted(f for f in skill_dir.rglob("*") if f.is_file() and "__pycache__" not in f.parts):
                rel = p.relative_to(skill_dir)
                expected_rels.add(rel.as_posix())
                target_file = dst / rel
                if not target_file.exists() or target_file.read_bytes() != p.read_bytes():
                    src_ok = False
                    break
            if src_ok:
                for shared_file in shared_files:
                    expected_rels.add(f"references/{shared_file.name}")
                    target_ref = dst / "references" / shared_file.name
                    if not target_ref.exists() or target_ref.read_bytes() != shared_file.read_bytes():
                        src_ok = False
                        break
            if src_ok and skill_dir.name == "drift-guard":
                hook_src = shared_dir / "hooks" / "pre-commit.sh"
                if hook_src.is_file():
                    expected_rels.add("hooks/pre-commit.sh")
                    target_hook = dst / "hooks" / "pre-commit.sh"
                    if not target_hook.exists() or target_hook.read_bytes() != hook_src.read_bytes():
                        src_ok = False
            if src_ok:
                actual_rels = {
                    f.relative_to(dst).as_posix()
                    for f in dst.rglob("*")
                    if f.is_file() and "__pycache__" not in f.parts
                }
                if actual_rels != expected_rels:
                    src_ok = False
            if src_ok:
                print(f"[up-to-date] {skill_dir.name} ({_tree_hash(dst)})")
            else:
                print(f"[stale] {skill_dir.name} (re-run with --force to update)")
                stale += 1
        return 1 if stale else 0

    target_root.mkdir(parents=True, exist_ok=True)
    installed = []
    for skill_dir in skill_dirs:
        dst = target_root / skill_dir.name
        if dst.exists():
            if not args.force:
                print(f"[skip] {dst} already exists (use --force to overwrite)")
                continue
            shutil.rmtree(dst)
        shutil.copytree(skill_dir, dst)
        refs_dir = dst / "references"
        refs_dir.mkdir(exist_ok=True)
        for shared_file in shared_files:
            shutil.copy2(shared_file, refs_dir / shared_file.name)
        if skill_dir.name == "drift-guard":
            hook_src = shared_dir / "hooks" / "pre-commit.sh"
            if hook_src.is_file():
                hooks_dir = dst / "hooks"
                hooks_dir.mkdir(exist_ok=True)
                shutil.copy2(hook_src, hooks_dir / "pre-commit.sh")
        installed.append(skill_dir.name)
        print(f"[ok] installed {skill_dir.name} -> {dst}")

    print(f"Done. Installed {len(installed)} skill(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
