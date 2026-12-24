#!/usr/bin/env python3
"""Zero-dependency pre-flight / post-edit gate for AI vibe-coding drift smells."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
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
}

CONFIG_SECRET_EXTS = {
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".properties",
    ".xml",
    ".plist",
}

SECRET_RE = re.compile(
    r"(?i)(sk-[a-z0-9_-]{16,}|sk_live_[a-z0-9]{16,}|whsec_[a-z0-9]{16,}|AIza[0-9A-Za-z_-]{25,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+)"
)

PRIVKEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")

# Linear (non-nested quantifier) silent-catch matcher covering JS/PHP/Dart/Python.
MULTILINE_EMPTY_CATCH_RE = re.compile(
    r"\b(?:catch\s*(?:\([^)]*\))?|on\s+[A-Z][A-Za-z0-9_<>]*)\s*\{\s*(?://[^\n]*)?\s*\}|\bexcept\b[^\n:]*:\s*(?:#[^\n]*)?\n[ \t]*(?:pass\b|\.{3})|\bexcept\b[^\n:]*:[ \t]*(?:pass\b|\.{3})"
)

# Require >=16 chars AND at least one digit (avoids flagging plain snake_case identifiers like 'session_secret_key').
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|password|passwd|db_?pass|jwt_?secret|token)\b\s*[:=]\s*['"](?!(?:<|\$\{|%[a-z]|your[_-]|changeme|example|placeholder|test|dummy|none|null|true|false))(?=[A-Za-z0-9_!@#$%^&*+=.:/-]*\d)(?=[A-Za-z0-9_!@#$%^&*+=.:/-]*[A-Za-z])([A-Za-z0-9_!@#$%^&*+=.:/-]{16,})['"]"""
)

# Also catch fallback literals after `= expr || '...'` / `?? '...'` / `?: '...'` (skip {var}/${var} interpolations).
SECRET_FALLBACK_RE = re.compile(
    r"""(?i)\b(?:SECRET|JWT_KEY|JWT_SECRET|API_KEY)\b[^\n;'"]{0,40}(?:\|\||\?\?|\?:)\s*['"](?!\{|\$\{)([^'"]{6,})['"]"""
)

# Built dynamically so this scanner never triggers its own stub/placeholder rules.
_STUB_PATTERN = r"(?:NotImplemented" + r"Error|Unimplemented" + r"Error|TODO\s*:\s*imp" + r"lement|FIXME\s*:\s*imp" + r"lement|throw\s+new\s+(?:Error|Exception)\s*\(\s*['\"]not imp" + r"lemented)"
_PLACEHOLDER_PATTERN = r"(?:lorem\s+" + r"ipsum|john\s+" + r"doe|123-456-" + r"7890|000-000-" + r"0000|test@test\.com|foo@bar\.com|example\.(?:com|org)|\b(?:fake" + r"Data|dummy" + r"Data|placeholder" + r"Data)\b)"

SECRET_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("CRITICAL", "GUARD-SECRET", "Potential hardcoded secret, token, or DB credential", SECRET_RE),
    ("HIGH", "GUARD-SECRET", "Potential hardcoded generic secret/password/token assignment", GENERIC_SECRET_ASSIGN_RE),
    ("HIGH", "GUARD-SECRET", "Hardcoded fallback secret/JWT key", SECRET_FALLBACK_RE),
    ("CRITICAL", "GUARD-PRIVKEY", "Embedded private key header", PRIVKEY_RE),
]

CODE_RULES: list[tuple[str, str, str, re.Pattern[str], set[str] | None]] = [
    ("HIGH", "GUARD-STUB", "Unimplemented stub or deferred work marker left in code",
     re.compile(_STUB_PATTERN, re.IGNORECASE), None),
    ("HIGH", "GUARD-MASS-ASSIGN", "Unfiltered request body passed directly to write",
     re.compile(r"(?:(?:create|update|fill)\s*\(\s*\$request->all\s*\(\s*\)|\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body))"), {".php", ".js", ".ts"}),
    ("MEDIUM", "GUARD-PLACEHOLDER", "Sample or dummy text left in source",
     re.compile(_PLACEHOLDER_PATTERN, re.IGNORECASE), None),
    ("MEDIUM", "GUARD-FAKE-DELAY", "Artificial Future.delayed stub (verify real async call)",
     re.compile(r"\bFuture\.delayed\s*\("), {".dart"}),
    ("MEDIUM", "GUARD-DEBUG-PRINT", "Leftover debug logging in source",
     re.compile(r"\b(?:console\.log|var_dump|dd|print_r|breakpoint)\s*\("), {".php", ".js", ".ts", ".jsx", ".tsx", ".py"}),
    ("MEDIUM", "GUARD-DEBUG-PRINT", "Leftover PHP/JS dump() call in source",
     re.compile(r"(?<!json\.)(?<!yaml\.)\bdump\s*\("), {".php", ".js", ".ts", ".jsx", ".tsx"}),
]

IGNORE_MARKER = "driftkit:ignore"
MAX_FILE_BYTES = 512_000
MAX_FINDINGS = 400


def _mask_group1(m: re.Match[str]) -> str:
    start = m.start(1) - m.start(0)
    end = m.end(1) - m.start(0)
    full = m.group(0)
    val = m.group(1)
    return full[:start] + f"{val[:4]}...<REDACTED>" + full[end:]


def redact(line: str) -> str:
    cleaned = SECRET_RE.sub(lambda m: f"{m.group(0)[:4]}...<REDACTED>", line.strip())
    cleaned = GENERIC_SECRET_ASSIGN_RE.sub(_mask_group1, cleaned)
    cleaned = SECRET_FALLBACK_RE.sub(_mask_group1, cleaned)
    if "PRIVATE KEY" in cleaned:
        return "<REDACTED_PRIVATE_KEY_HEADER>"
    return cleaned[:160]


def _is_gitignored(repo: Path, f_rel: str) -> bool:
    try:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", "--", f_rel],
            cwd=repo,
            capture_output=True,
            check=False,
        )
        return proc.returncode == 0
    except OSError:
        return False


def _unquote_git_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


def get_changed_files(repo: Path, staged_only: bool = False) -> list[Path] | None:
    cmd = (
        ["git", "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=ACM"]
        if staged_only
        else ["git", "-c", "core.quotepath=false", "status", "--porcelain", "--untracked-files=all"]
    )
    try:
        proc = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None

    files: list[Path] = []
    for raw_line in proc.stdout.splitlines():
        if not raw_line.strip():
            continue
        if staged_only:
            rel_path = raw_line.strip()
        else:
            if len(raw_line) < 4:
                continue
            rel_path = raw_line[3:].strip()
            if " -> " in rel_path:
                rel_path = rel_path.split(" -> ", 1)[1].strip()
        p = repo / _unquote_git_path(rel_path)
        if p.is_file():
            files.append(p)
    return files


def iter_files(repo: Path, changed_only: bool, staged_only: bool = False) -> tuple[list[Path], str, str | None]:
    if staged_only or changed_only:
        changed = get_changed_files(repo, staged_only=staged_only)
        if changed is not None:
            return changed, ("git_staged" if staged_only else "git_changed"), None
        note = "git command failed or not a git repository; fell back to full_repo scan"
    else:
        note = None
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            collected.append(Path(dirpath) / fname)
    return collected, "full_repo", note


def _detect_external_analyzers(repo: Path, saw_py: bool) -> list[str]:
    """Detect real AST/type/security tools available locally without re-walking the repo."""
    found: list[str] = []
    candidates: list[tuple[str, bool]] = [
        ("gitleaks", True),
        ("semgrep", True),
        ("ruff", (repo / "pyproject.toml").exists() or saw_py),
        ("mypy", (repo / "pyproject.toml").exists()),
        ("tsc", (repo / "tsconfig.json").exists() or (repo / "package.json").exists()),
        ("eslint", (repo / "package.json").exists()),
        ("phpstan", (repo / "composer.json").exists()),
        ("flutter", (repo / "pubspec.yaml").exists()),
    ]
    for tool, relevant in candidates:
        if relevant and shutil.which(tool):
            found.append(tool)
    return found


def _scan_python_ast(text: str, f_rel: str) -> list[tuple[str, str, str, int, str]]:
    """Zero-dependency stdlib AST pass for Python files (eliminates regex guesswork)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    sub_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name in {"run", "Popen", "call"}:
                    sub_aliases.add(alias.asname or alias.name)
    hits: list[tuple[str, str, str, int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            body = node.body
            if len(body) == 1:
                stmt = body[0]
                is_pass = isinstance(stmt, ast.Pass)
                is_ellipsis = isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis
                if is_pass or is_ellipsis:
                    kind = "pass" if is_pass else "..."
                    hits.append(("HIGH", "GUARD-SILENT-CATCH", f"AST: except handler swallows error with {kind}", node.lineno, f"except ...: {kind}"))
        elif isinstance(node, ast.Call):
            fn_name: str | None = None
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"run", "Popen", "call"} and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                fn_name = f"subprocess.{node.func.attr}"
            elif isinstance(node.func, ast.Name) and node.func.id in sub_aliases:
                fn_name = node.func.id
            if fn_name:
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if shell_true:
                    hits.append(("HIGH", "GUARD-CMD-SHELL", "AST: subprocess called with shell=True", node.lineno, f"{fn_name}(..., shell=True)"))
    return hits


def _record(
    findings: list[dict[str, Any]],
    sev_counts: Counter[str],
    rule_counts: Counter[str],
    sev: str,
    rule_id: str,
    desc: str,
    f_rel: str,
    line_no: int,
    snippet: str,
    truncated_ref: list[int],
) -> None:
    sev_counts[sev] += 1
    rule_counts[rule_id] += 1
    if len(findings) < MAX_FINDINGS:
        findings.append({
            "severity": sev,
            "rule": rule_id,
            "description": desc,
            "file": f_rel,
            "line": line_no,
            "snippet": snippet,
        })
    else:
        truncated_ref[0] += 1


def scan_repo(repo: Path, changed_only: bool = False, staged_only: bool = False, excludes: set[str] | None = None) -> dict[str, Any]:
    files, mode, mode_note = iter_files(repo, changed_only, staged_only=staged_only)
    extra_excludes = excludes or set()
    findings: list[dict[str, Any]] = []
    sev_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    files_scanned = 0
    saw_py = False
    skipped_oversized = 0
    skipped_gitignored_env = 0
    truncated_ref = [0]

    for fpath in files:
        try:
            f_rel = fpath.relative_to(repo).as_posix()
        except ValueError:
            continue
        parts = set(Path(f_rel).parts)
        if parts.intersection(SKIP_DIRS) or parts.intersection(extra_excludes):
            continue
        ext = fpath.suffix.lower()
        is_blade = fpath.name.endswith(".blade.php")
        is_env = fpath.name.startswith(".env") and not fpath.name.endswith(".example")
        is_config = ext in CONFIG_SECRET_EXTS
        is_test = bool(parts.intersection({"tests", "test"}))
        if ext not in SCAN_EXTS and not is_blade and not is_env and not is_config:
            continue
        if fpath.name.endswith((".g.dart", ".freezed.dart", ".min.js", ".lock")):
            continue
        if is_env and mode == "full_repo" and _is_gitignored(repo, f_rel):
            skipped_gitignored_env += 1
            continue
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_oversized += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        files_scanned += 1
        if ext == ".py":
            saw_py = True
        lines = text.splitlines()
        for i, line in enumerate(lines, start=1):
            # Never allow driftkit:ignore to suppress secret/private-key rules.
            matched_secret_rule = False
            for sev, rule_id, desc, pat in SECRET_RULES:
                if pat.search(line):
                    if rule_id == "GUARD-SECRET" and matched_secret_rule:
                        continue
                    matched_secret_rule = True
                    _record(findings, sev_counts, rule_counts, sev, rule_id, desc, f_rel, i, redact(line), truncated_ref)

            if is_env or is_test or is_config or IGNORE_MARKER in line:
                continue

            stripped = line.strip()
            # Skip regex literal definitions to prevent scanner self-matching.
            if "re.compile(" in line:
                continue
            if stripped.startswith(("//", "#", "/*", "*")) and not any(
                tok in stripped for tok in ("TODO", "FIXME")
            ):
                continue

            for sev, rule_id, desc, pat, exts in CODE_RULES:
                if exts is not None and ext not in exts:
                    continue
                if pat.search(line):
                    _record(findings, sev_counts, rule_counts, sev, rule_id, desc, f_rel, i, redact(line), truncated_ref)

        # AST-backed Python checks (exact syntax nodes; zero regex guesswork).
        ast_catch_lines: set[int] = set()
        if ext == ".py" and not is_env and not is_test:
            for sev, rule_id, desc, line_no, snippet in _scan_python_ast(text, f_rel):
                if rule_id == "GUARD-SILENT-CATCH":
                    ast_catch_lines.add(line_no)
                _record(findings, sev_counts, rule_counts, sev, rule_id, desc, f_rel, line_no, snippet, truncated_ref)

        # Multi-line empty catch detection (skip .env, config, and test suites).
        if not is_env and not is_test and not is_config:
            for m in MULTILINE_EMPTY_CATCH_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                if line_no in ast_catch_lines:
                    continue
                line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                if IGNORE_MARKER in line_text or "re.compile(" in line_text:
                    continue
                _record(
                    findings,
                    sev_counts,
                    rule_counts,
                    "HIGH",
                    "GUARD-SILENT-CATCH",
                    "Empty catch block swallows errors silently",
                    f_rel,
                    line_no,
                    m.group(0).replace("\n", " ").strip()[:140],
                    truncated_ref,
                )

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["file"], x["line"]))
    gate = "BLOCKED" if (sev_counts.get("CRITICAL", 0) > 0 or sev_counts.get("HIGH", 0) > 0) else "PASS"

    return {
        "schema": "driftkit.guard.v1",
        "repo_root": str(repo),
        "mode": mode,
        "mode_note": mode_note,
        "summary": {
            "files_scanned": files_scanned,
            "skipped_oversized_files": skipped_oversized,
            "skipped_gitignored_env": skipped_gitignored_env,
            "findings_total": sum(sev_counts.values()),
            "findings_returned": len(findings),
            "findings_truncated": truncated_ref[0],
            "by_severity": dict(sev_counts),
            "by_rule": dict(rule_counts.most_common()),
            "gate": gate,
            "recommended_analyzers": _detect_external_analyzers(repo, saw_py),
            "note": "Combines stdlib Python AST + regex triage. Pair with recommended_analyzers and real runtime tests.",
        },
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run fast pre-flight/post-edit drift gate.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--changed", action="store_true", help="Scan only git-changed/untracked files")
    parser.add_argument("--staged", action="store_true", help="Scan only git-staged files (ideal for pre-commit hooks)")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0 even when gate is BLOCKED (audit-only mode)")
    parser.add_argument("--out", default="_audit/guard-index.json", help="Output JSON path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    report = scan_repo(repo, changed_only=args.changed, staged_only=args.staged, excludes=set(args.exclude))
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = repo / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    print(f"[drift-guard] mode={report['mode']} scanned={s['files_scanned']} skipped_oversized={s['skipped_oversized_files']} gate={s['gate']}")
    if report["mode_note"]:
        print(f"  warning: {report['mode_note']}")
    print(f"  findings={s['findings_total']} truncated={s['findings_truncated']} by_severity={s['by_severity']}")
    print(f"  wrote: {out_path}")
    if s["gate"] == "BLOCKED" and not args.no_fail:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
