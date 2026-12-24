#!/usr/bin/env python3
"""Install driftkit skills into any agent skills directory."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Install driftkit skills (drift-guard, drift-core, drift-sync, drift-sec, drift-ux).")
    parser.add_argument("--target", required=True, help="Destination skills directory (e.g. .agents/skills)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing skill directories")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent
    skills_src = repo_root / "skills"
    shared_dir = repo_root / "shared"
    shared_files = sorted(p for p in shared_dir.iterdir() if p.is_file() and p.suffix == ".md")
    target_root = Path(args.target).expanduser().resolve()
    target_root.mkdir(parents=True, exist_ok=True)

    installed = []
    for skill_dir in sorted(p for p in skills_src.iterdir() if p.is_dir()):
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
        installed.append(skill_dir.name)
        print(f"[ok] installed {skill_dir.name} -> {dst}")

    print(f"Done. Installed {len(installed)} skill(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
