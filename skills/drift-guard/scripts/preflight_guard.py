#!/usr/bin/env python3
"""Zero-dependency pre-flight / post-edit gate for AI vibe-coding drift smells."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "build",
    "dist",
    ".dart_tool",
    ".gradle",
    ".idea",
    "__pycache__",
    ".venv",
    "venv",
    "storage",
    "cache",
    "Pods",
    "_audit",
}

SCAN_EXTS = {
    ".py",
    ".php",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".dart",
    ".go",
    ".rb",
    ".java",
    ".kt",
    ".vue",
    ".html",
    ".blade.php",
}

SECRET_RE = re.compile(
    r"(?i)(sk-[a-z0-9_-]{16,}|sk_live_[a-z0-9]{16,}|AIza[0-9A-Za-z_-]{25,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+)"
)

RULES: list[tuple[str, str, str, re.Pattern[str], set[str] | None]] = [
    ("CRITICAL", "GUARD-SECRET", "Potential hardcoded secret or DB credential", SECRET_RE, None),
    ("CRITICAL", "GUARD-PRIVKEY", "Embedded private key header",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), None),
    ("HIGH", "GUARD-STUB", "Unimplemented stub or deferred TODO left in code",
     re.compile(r"(?:NotImplementedError|UnimplementedError|TODO\s*:\s*implement|FIXME\s*:\s*implement|throw\s+new\s+(?:Error|Exception)\s*\(\s*['\"]not implemented)", re.IGNORECASE), None),
    ("HIGH", "GUARD-SILENT-CATCH", "Empty catch block swallows errors silently",
     re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}"), None),
    ("HIGH", "GUARD-MASS-ASSIGN", "Unfiltered request body passed directly to write",
     re.compile(r"(?:(?:create|update|fill)\s*\(\s*\$request->all\s*\(\s*\)|\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body))"), {".php", ".js", ".ts"}),
    ("MEDIUM", "GUARD-PLACEHOLDER", "Placeholder or lorem ipsum data in source",
     re.compile(r"(?:lorem ipsum|john doe|123-456-7890|test@test\.com|example\.com|\b(?:fakeData|dummyData|placeholderData)\b)", re.IGNORECASE), None),
    ("MEDIUM", "GUARD-FAKE-DELAY", "Artificial Future.delayed/setTimeout stub (verify real async call)",
     re.compile(r"\bFuture\.delayed\s*\("), {".dart"}),
    ("MEDIUM", "GUARD-DEBUG-PRINT", "Leftover debug logging in source",
     re.compile(r"\b(?:console\.log|var_dump|dd\(|dump\(|print_r\(|breakpoint\()"), {".php", ".js", ".ts", ".jsx", ".tsx", ".py"}),
]


def redact(line: str) -> str:
    cleaned = SECRET_RE.sub(lambda m: f"{m.group(0)[:4]}...<REDACTED>", line.strip())
    if "PRIVATE KEY" in cleaned:
        return "<REDACTED_PRIVATE_KEY_HEADER>"
    return cleaned[:160]


def get_changed_files(repo: Path) -> list[Path] | None:
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None

    files: list[Path] = []
    for raw_line in proc.stdout.splitlines():
        if len(raw_line) < 4:
            continue
        rel_path = raw_line[3:].strip()
        if " -> " in rel_path:
            rel_path = rel_path.split(" -> ", 1)[1].strip()
        p = repo / rel_path
        if p.is_file():
            files.append(p)
    return files


def iter_files(repo: Path, changed_only: bool) -> tuple[list[Path], str]:
    if changed_only:
        changed = get_changed_files(repo)
        if changed is not None:
            return changed, "git_changed"
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            collected.append(Path(dirpath) / fname)
    return collected, "full_repo"


def scan_repo(repo: Path, changed_only: bool = False) -> dict[str, Any]:
    files, mode = iter_files(repo, changed_only)
    findings: list[dict[str, Any]] = []
    sev_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    files_scanned = 0

    for fpath in files:
        try:
            f_rel = fpath.relative_to(repo).as_posix()
        except ValueError:
            continue
        parts = set(Path(f_rel).parts)
        if parts.intersection(SKIP_DIRS):
            continue
        ext = fpath.suffix.lower()
        is_blade = fpath.name.endswith(".blade.php")
        if ext not in SCAN_EXTS and not is_blade:
            continue
        if fpath.name.endswith((".g.dart", ".freezed.dart", ".min.js", ".lock")):
            continue
        # Skip test suites to reduce noise on intentional fixtures
        if "tests" in parts or "test" in parts:
            continue
        try:
            if fpath.stat().st_size > 512_000:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        files_scanned += 1
        for i, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "#", "/*", "*")) and not any(
                tok in stripped for tok in ("TODO", "FIXME", "PRIVATE KEY")
            ):
                continue
            for sev, rule_id, desc, pat, exts in RULES:
                if exts is not None and ext not in exts:
                    continue
                if pat.search(line):
                    sev_counts[sev] += 1
                    rule_counts[rule_id] += 1
                    if len(findings) < 400:
                        findings.append({
                            "severity": sev,
                            "rule": rule_id,
                            "description": desc,
                            "file": f_rel,
                            "line": i,
                            "snippet": redact(line),
                        })

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["file"], x["line"]))

    return {
        "schema": "driftkit.guard.v1",
        "repo_root": str(repo),
        "mode": mode,
        "summary": {
            "files_scanned": files_scanned,
            "findings_total": len(findings),
            "by_severity": dict(sev_counts),
            "by_rule": dict(rule_counts.most_common()),
            "gate": "BLOCKED" if (sev_counts.get("CRITICAL", 0) > 0 or sev_counts.get("HIGH", 0) > 0) else "PASS",
        },
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run fast pre-flight/post-edit drift gate.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--changed", action="store_true", help="Scan only git-changed/untracked files")
    parser.add_argument("--out", default="_audit/guard-index.json", help="Output JSON path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    report = scan_repo(repo, changed_only=args.changed)
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = repo / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    print(f"[drift-guard] mode={report['mode']} scanned={s['files_scanned']} gate={s['gate']}")
    print(f"  findings={s['findings_total']} by_severity={s['by_severity']}")
    print(f"  wrote: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
