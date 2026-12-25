#!/usr/bin/env python3
"""Zero-dependency pre-flight / post-edit gate for AI vibe-coding drift smells."""

from __future__ import annotations

import argparse
import ast
import hashlib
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
    r"(?i)(sk-[a-z0-9_-]{16,}|pk_live_[a-z0-9]{12,}|sk_live_[a-z0-9]{16,}|whsec_[a-z0-9]{16,}|AIza[0-9A-Za-z_-]{25,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+)"
)

PRIVKEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")

# Linear (non-nested quantifier) silent-catch matcher covering JS/PHP/Dart/Python.
_CATCH_COMMENT = r"(?://[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*\*/)"
MULTILINE_EMPTY_CATCH_RE = re.compile(
    rf"\b(?:catch\s*(?:\([^)]*\))?|on\s+[A-Z][A-Za-z0-9_<>]*)\s*\{{\s*(?:{_CATCH_COMMENT}\s*)*\}}|\bexcept\b[^\n:]*:\s*(?:#[^\n]*)?\n[ \t]*(?:pass\b|\.{3})|\bexcept\b[^\n:]*:[ \t]*(?:pass\b|\.{3})"
)

# Match quoted secret/password/token assignments (>=8 chars, skips obvious placeholders and pure lowercase snake_case labels like 'refresh_token_header').
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|password|passwd|db_?pass|jwt_?secret|token)\b\s*[:=]\s*['"](?!(?:<|\$\{|%[a-z]|your[_-]|changeme|example|placeholder|test|dummy|none|null|true|false|\*+))(?![a-z]+(?:_[a-z]+)+['"])([A-Za-z0-9_!@#$%^&*+=.:/-]{8,})['"]"""
)

# Match unquoted .env secrets (e.g. DB_PASSWORD=..., AWS_SECRET_ACCESS_KEY=...).
ENV_SECRET_RE = re.compile(
    r"""(?im)^[ \t]*(?:export[ \t]+)?(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|DB_PASS|SECRET|API_?KEY|ACCESS_?KEY|AUTH_?TOKEN|PRIVATE_?KEY|JWT_KEY|JWT_SECRET))\s*=\s*(?!['"]?(?:<|\$\{|your[_-]|changeme|example|placeholder|null|none|true|false|\s*$))['"]?([^\s#'"]{6,})['"]?"""
)

# Catch fallback literals after `||`, `??`, `?:`, or Python `or` (skip {var}/${var} interpolations).
SECRET_FALLBACK_RE = re.compile(
    r"""(?i)\b(?:SECRET|JWT_KEY|JWT_SECRET|API_KEY)\b[^\n;]{0,60}(?:\|\||\?\?|\?:|\bor\b)\s*['"](?!\{|\$\{)([^'"]{6,})['"]"""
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

MULTILINE_MASS_ASSIGN_RE = re.compile(
    r"(?:(?:create|update|fill)\s*\(\s*\$request->all\s*\(\s*\)|\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body))"
)

CODE_RULES: list[tuple[str, str, str, re.Pattern[str], set[str] | None]] = [
    ("HIGH", "GUARD-STUB", "Unimplemented stub or deferred work marker left in code",
     re.compile(_STUB_PATTERN, re.IGNORECASE), None),
    ("MEDIUM", "GUARD-PLACEHOLDER", "Sample or dummy text left in source",
     re.compile(_PLACEHOLDER_PATTERN, re.IGNORECASE), None),
    ("MEDIUM", "GUARD-FAKE-DELAY", "Artificial Future.delayed stub (verify real async call)",
     re.compile(r"\bFuture\.delayed\s*\("), {".dart"}),
    ("MEDIUM", "GUARD-DEBUG-PRINT", "Leftover debug logging in source",
     re.compile(r"\b(?:console\.log|var_dump|dd|print_r|breakpoint)\s*\("), {".php", ".js", ".ts", ".jsx", ".tsx", ".py"}),
    ("MEDIUM", "GUARD-DEBUG-PRINT", "Leftover standalone PHP/JS dump() call in source",
     re.compile(r"(?<![.\w])dump\s*\("), {".php", ".js", ".ts", ".jsx", ".tsx"}),
]

IGNORE_MARKER = "driftkit:ignore"
MAX_FILE_BYTES = 512_000
MAX_FINDINGS = 400


def _mask_val(val: str) -> str:
    # Never leak a large fraction of short secrets.
    if len(val) <= 10:
        return "<REDACTED>"
    return f"{val[:2]}...<REDACTED>"


def _mask_group1(m: re.Match[str]) -> str:
    start = m.start(1) - m.start(0)
    end = m.end(1) - m.start(0)
    full = m.group(0)
    val = m.group(1)
    return full[:start] + _mask_val(val) + full[end:]


def redact(line: str, is_env: bool = False) -> str:
    cleaned = SECRET_RE.sub(lambda m: _mask_val(m.group(0)), line.strip())
    cleaned = GENERIC_SECRET_ASSIGN_RE.sub(_mask_group1, cleaned)
    cleaned = SECRET_FALLBACK_RE.sub(_mask_group1, cleaned)
    if is_env:
        cleaned = ENV_SECRET_RE.sub(_mask_group1, cleaned)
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


def get_changed_files(repo: Path, staged_only: bool = False, base_ref: str | None = None) -> list[Path] | None:
    if base_ref:
        cmd = ["git", "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=ACM", f"{base_ref}...HEAD"]
    elif staged_only:
        cmd = ["git", "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=ACM"]
    else:
        cmd = ["git", "-c", "core.quotepath=false", "status", "--porcelain", "--untracked-files=all"]
    try:
        proc = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None

    files: list[Path] = []
    for raw_line in proc.stdout.splitlines():
        if not raw_line.strip():
            continue
        if staged_only or base_ref:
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


def iter_files(repo: Path, changed_only: bool, staged_only: bool = False, base_ref: str | None = None) -> tuple[list[Path], str, str | None]:
    if base_ref or staged_only or changed_only:
        changed = get_changed_files(repo, staged_only=staged_only, base_ref=base_ref)
        if changed is not None:
            if base_ref:
                return changed, f"git_base:{base_ref}", None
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
    os_aliases: set[str] = set()
    sub_mod_aliases: set[str] = {"subprocess"}
    os_mod_aliases: set[str] = {"os"}
    sub_funcs = {"run", "Popen", "call", "check_output", "check_call"}
    os_funcs = {"system", "popen"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    sub_mod_aliases.add(alias.asname or alias.name)
                elif alias.name == "os":
                    os_mod_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name in sub_funcs:
                    sub_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for alias in node.names:
                if alias.name in os_funcs:
                    os_aliases.add(alias.asname or alias.name)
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
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in os_funcs
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in os_mod_aliases
            ) or (isinstance(node.func, ast.Name) and node.func.id in os_aliases):
                os_name = f"os.{node.func.attr}" if isinstance(node.func, ast.Attribute) else node.func.id
                hits.append(("HIGH", "GUARD-CMD-SHELL", f"AST: {os_name}() executes through a shell", node.lineno, f"{os_name}(...)"))
                continue
            fn_name: str | None = None
            if isinstance(node.func, ast.Attribute) and node.func.attr in sub_funcs and isinstance(node.func.value, ast.Name) and node.func.value.id in sub_mod_aliases:
                fn_name = f"{node.func.value.id}.{node.func.attr}"
            elif isinstance(node.func, ast.Name) and node.func.id in sub_aliases:
                fn_name = node.func.id
            if fn_name:
                for kw in node.keywords:
                    if kw.arg != "shell":
                        continue
                    is_explicit_false = isinstance(kw.value, ast.Constant) and kw.value.value in (False, 0, None)
                    if not is_explicit_false:
                        hits.append(("HIGH", "GUARD-CMD-SHELL", "AST: subprocess called with non-false shell argument", node.lineno, f"{fn_name}(..., shell=...)"))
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


def _run_external_analyzers(repo: Path, tools: list[str]) -> list[dict[str, Any]]:
    """Run installed real AST/type/security analyzers safely (shell=False, bounded output)."""
    cmd_map: dict[str, list[str]] = {
        "ruff": ["ruff", "check", "--output-format", "json", "."],
        "mypy": ["mypy", "--no-error-summary", "."],
        "tsc": ["tsc", "--noEmit"],
        "eslint": ["eslint", "-f", "json", "."],
        "phpstan": ["phpstan", "analyse", "--error-format=json", "--no-progress"],
        "flutter": ["flutter", "analyze", "--no-pub"],
        "gitleaks": ["gitleaks", "detect", "--source", ".", "--no-git", "--report-format", "json", "--report-path", "-"],
        "semgrep": ["semgrep", "--config", "auto", "--json", "--quiet", "."],
    }
    results: list[dict[str, Any]] = []
    for tool in tools:
        cmd = cmd_map.get(tool)
        if not cmd:
            continue
        try:
            proc = subprocess.run(
                cmd,
                cwd=repo,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append({
                "tool": tool,
                "command": " ".join(cmd),
                "status": "error",
                "exit_code": None,
                "findings_count": None,
                "sample": [f"{type(exc).__name__}: {exc}"[:160]],
            })
            continue

        raw_out = (proc.stdout or "").strip()
        raw_err = (proc.stderr or "").strip()
        findings_count: int | None = None
        sample: list[str] = []
        parse_note: str | None = None
        if tool in {"ruff", "eslint", "gitleaks", "semgrep", "phpstan"} and raw_out:
            try:
                parsed = json.loads(raw_out)
                if isinstance(parsed, list):
                    findings_count = len(parsed)
                    for item in parsed[:10]:
                        sample.append(redact(json.dumps(item, ensure_ascii=False)))
                elif isinstance(parsed, dict):
                    if "results" in parsed and isinstance(parsed["results"], list):
                        findings_count = len(parsed["results"])
                        sample = [redact(json.dumps(x, ensure_ascii=False)) for x in parsed["results"][:10]]
                    elif "totals" in parsed and isinstance(parsed["totals"], dict):
                        findings_count = int(parsed["totals"].get("file_errors", 0))
                        sample = [redact(json.dumps(parsed["totals"], ensure_ascii=False))]
            except json.JSONDecodeError as exc:
                parse_note = f"json_parse_error: {exc.msg}"
        if not sample:
            text_lines = (raw_out or raw_err).splitlines()
            sample = [redact(ln) for ln in text_lines[:10]]
        status = "clean" if proc.returncode == 0 else "findings"
        if status == "clean" and findings_count:
            status = "findings"
        results.append({
            "tool": tool,
            "command": " ".join(cmd),
            "status": status,
            "exit_code": proc.returncode,
            "findings_count": findings_count,
            "parse_note": parse_note,
            "sample": sample,
        })
    return results


def scan_repo(repo: Path, changed_only: bool = False, staged_only: bool = False, base_ref: str | None = None, excludes: set[str] | None = None, run_analyzers: bool = False) -> dict[str, Any]:
    files, mode, mode_note = iter_files(repo, changed_only, staged_only=staged_only, base_ref=base_ref)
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
        is_test = bool(parts.intersection({"tests", "test", "spec", "__tests__", "fixtures"})) or bool(
            re.search(r"(?:_test\.py$|\.test\.[^.]+$|\.spec\.[^.]+$)", fpath.name)
        )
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
                    _record(findings, sev_counts, rule_counts, sev, rule_id, desc, f_rel, i, redact(line, is_env=is_env), truncated_ref)
            if is_env and not matched_secret_rule and ENV_SECRET_RE.search(line):
                _record(findings, sev_counts, rule_counts, "HIGH", "GUARD-SECRET", "Unquoted secret/password assignment in .env file", f_rel, i, redact(line, is_env=True), truncated_ref)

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

        # Multi-line mass assignment check for PHP/JS/TS.
        if ext in {".php", ".js", ".ts"} and not is_env and not is_test:
            for m in MULTILINE_MASS_ASSIGN_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                if IGNORE_MARKER in line_text or "re.compile(" in line_text or line_text.strip().startswith(("//", "#", "/*", "*")):
                    continue
                _record(
                    findings,
                    sev_counts,
                    rule_counts,
                    "HIGH",
                    "GUARD-MASS-ASSIGN",
                    "Unfiltered request body passed directly to write",
                    f_rel,
                    line_no,
                    m.group(0).replace("\n", " ").strip()[:140],
                    truncated_ref,
                )

        # Multi-line empty catch detection (skip Python — handled cleanly by AST — plus .env, config, and test suites).
        if ext != ".py" and not is_env and not is_test and not is_config:
            for m in MULTILINE_EMPTY_CATCH_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                if line_no in ast_catch_lines:
                    continue
                line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                if IGNORE_MARKER in line_text or "re.compile(" in line_text:
                    continue
                line_start = text.rfind("\n", 0, m.start()) + 1
                prefix = text[line_start:m.start()]
                if prefix.count("'") % 2 == 1 or prefix.count('"') % 2 == 1:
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
    blocked_reasons: list[str] = []
    if sev_counts.get("CRITICAL", 0) > 0 or sev_counts.get("HIGH", 0) > 0:
        blocked_reasons.append("high_or_critical_findings")
    if skipped_oversized > 0:
        blocked_reasons.append(f"skipped_oversized_files={skipped_oversized}")
    recommended = _detect_external_analyzers(repo, saw_py)
    external_results = _run_external_analyzers(repo, recommended) if run_analyzers else []
    for res in external_results:
        if res["status"] == "findings":
            blocked_reasons.append(f"external_analyzer_findings:{res['tool']}")
    gate = "BLOCKED" if blocked_reasons else "PASS"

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
            "blocked_reasons": blocked_reasons,
            "recommended_analyzers": recommended,
            "external_analyzers_run": len(external_results),
            "note": "Combines stdlib Python AST + regex triage. Pass --run-analyzers to execute installed compiler/AST/secret engines.",
        },
        "external_analyzers": external_results,
        "findings": findings,
    }


def _load_config(repo: Path, explicit_path: str = "") -> dict[str, Any]:
    """Load optional .driftkit.json config without external dependencies."""
    cfg_path = (Path(explicit_path) if explicit_path else repo / ".driftkit.json")
    if explicit_path and not cfg_path.is_absolute():
        cfg_path = repo / cfg_path
    if not cfg_path.is_file():
        return {}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Invalid driftkit config {cfg_path}: {exc}")


def _finding_fingerprint(item: dict[str, Any]) -> str:
    """Line-number-independent fingerprint so moving lines does not break baselines."""
    raw = f"{item.get('rule', '')}|{item.get('file', '')}|{item.get('snippet', '')}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _load_baseline(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Invalid baseline file {path}: {exc}")
    fps = data.get("fingerprints", []) if isinstance(data, dict) else []
    return {str(x) for x in fps}


def _save_baseline(findings: list[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fps = sorted({_finding_fingerprint(f) for f in findings})
    payload = {
        "schema": "driftkit.baseline.v1",
        "count": len(fps),
        "fingerprints": fps,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert a drift-guard report to SARIF 2.1.0 for GitHub Code Scanning."""
    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
    }
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in report.get("findings", []):
        rule_id = str(item.get("rule", "GUARD-UNKNOWN"))
        desc = str(item.get("description", rule_id))
        sev = str(item.get("severity", "MEDIUM")).upper()
        level = level_map.get(sev, "warning")
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": desc},
                "defaultConfiguration": {"level": level},
            }
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{desc}: {item.get('snippet', '')}"},
            "partialFingerprints": {"primaryLocationLineHash": item.get("fingerprint", _finding_fingerprint(item))},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item.get("file", ""))},
                    "region": {"startLine": max(1, int(item.get("line", 1)))},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "driftkit-guard",
                    "informationUri": "https://github.com/rajamsaddqiue/driftkit",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run fast pre-flight/post-edit drift gate.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--config", default="", help="Optional path to .driftkit.json config")
    parser.add_argument("--changed", action="store_true", help="Scan only git-changed/untracked files")
    parser.add_argument("--staged", action="store_true", help="Scan only git-staged files (ideal for pre-commit hooks)")
    parser.add_argument("--base", default="", help="Scan only files changed between <base>...HEAD (ideal for CI pull requests)")
    parser.add_argument("--run-analyzers", action="store_true", help="Execute locally installed real analyzers (ruff, mypy, tsc, eslint, phpstan, flutter, gitleaks, semgrep)")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--baseline", default="", help="Baseline JSON path to suppress known existing findings")
    parser.add_argument("--save-baseline", default="", help="Save current findings as a baseline JSON and exit 0")
    parser.add_argument("--format", choices=("json", "sarif"), default="json", help="Primary output format")
    parser.add_argument("--sarif-out", default="", help="Optional extra SARIF 2.1.0 output path")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0 even when gate is BLOCKED (audit-only mode)")
    parser.add_argument("--out", default="_audit/guard-index.json", help="Output path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    cfg = _load_config(repo, args.config)
    cfg_excludes = set(str(x) for x in cfg.get("exclude", [])) if isinstance(cfg.get("exclude"), list) else set()
    fail_on_raw = cfg.get("fail_on", ["CRITICAL", "HIGH"])
    fail_on = {str(x).upper() for x in fail_on_raw} if isinstance(fail_on_raw, list) else {"CRITICAL", "HIGH"}

    report = scan_repo(
        repo,
        changed_only=args.changed,
        staged_only=args.staged,
        base_ref=args.base or None,
        excludes=cfg_excludes | set(args.exclude),
        run_analyzers=args.run_analyzers,
    )

    for item in report["findings"]:
        item["fingerprint"] = _finding_fingerprint(item)

    if args.save_baseline:
        b_path = Path(args.save_baseline)
        if not b_path.is_absolute():
            b_path = repo / b_path
        _save_baseline(report["findings"], b_path)
        print(f"[drift-guard] saved baseline ({len(report['findings'])} finding(s)) -> {b_path}")
        return 0

    baseline_arg = args.baseline or (str(cfg.get("baseline")) if cfg.get("baseline") else "")
    baseline_suppressed = 0
    if baseline_arg:
        b_path = Path(baseline_arg)
        if not b_path.is_absolute():
            b_path = repo / b_path
        known = _load_baseline(b_path)
        if known:
            kept: list[dict[str, Any]] = []
            for item in report["findings"]:
                if item["fingerprint"] in known:
                    baseline_suppressed += 1
                else:
                    kept.append(item)
            report["findings"] = kept
            new_sev: Counter[str] = Counter(x["severity"] for x in kept)
            new_rules: Counter[str] = Counter(x["rule"] for x in kept)
            s = report["summary"]
            s["baseline_suppressed_count"] = baseline_suppressed
            s["findings_total"] = len(kept)
            s["findings_returned"] = len(kept)
            s["by_severity"] = dict(new_sev)
            s["by_rule"] = dict(new_rules.most_common())
            blocked_reasons = [r for r in s["blocked_reasons"] if r != "high_or_critical_findings"]
            if any(new_sev.get(lvl, 0) > 0 for lvl in fail_on):
                blocked_reasons.insert(0, "high_or_critical_findings")
            s["blocked_reasons"] = blocked_reasons
            s["gate"] = "BLOCKED" if blocked_reasons else "PASS"
        else:
            report["summary"]["baseline_suppressed_count"] = 0
    else:
        report["summary"]["baseline_suppressed_count"] = 0
        if fail_on != {"CRITICAL", "HIGH"}:
            s = report["summary"]
            sev_map = s["by_severity"]
            blocked_reasons = [r for r in s["blocked_reasons"] if r != "high_or_critical_findings"]
            if any(sev_map.get(lvl, 0) > 0 for lvl in fail_on):
                blocked_reasons.insert(0, "high_or_critical_findings")
            s["blocked_reasons"] = blocked_reasons
            s["gate"] = "BLOCKED" if blocked_reasons else "PASS"

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = repo / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    primary_payload = _to_sarif(report) if args.format == "sarif" else report
    out_path.write_text(json.dumps(primary_payload, indent=2), encoding="utf-8")

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        if not sarif_path.is_absolute():
            sarif_path = repo / sarif_path
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(_to_sarif(report), indent=2), encoding="utf-8")

    s = report["summary"]
    print(f"[drift-guard] mode={report['mode']} scanned={s['files_scanned']} skipped_oversized={s['skipped_oversized_files']} gate={s['gate']}")
    if report["mode_note"]:
        print(f"  warning: {report['mode_note']}")
    if baseline_arg:
        print(f"  baseline_suppressed={baseline_suppressed}")
    print(f"  findings={s['findings_total']} truncated={s['findings_truncated']} by_severity={s['by_severity']}")
    print(f"  wrote: {out_path}")
    if s["gate"] == "BLOCKED" and not args.no_fail:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
