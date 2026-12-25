#!/usr/bin/env python3
"""Deterministic, secret-redacting static security sweep for Backend + Flutter."""

from __future__ import annotations

import argparse
import ast
import hashlib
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
    ".php",
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".go",
    ".rb",
    ".java",
    ".kt",
    ".dart",
    ".xml",
    ".plist",
    ".env",
    ".yaml",
    ".yml",
    ".json",
    ".gradle",
}

SECRET_VALUE_RE = re.compile(
    r"(?i)(sk-[a-z0-9_-]{12,}|pk_live_[a-z0-9]{12,}|sk_live_[a-z0-9]{12,}|whsec_[a-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+)"
)

# Match quoted secret/password/token assignments (>=8 chars, skips placeholders and pure lowercase snake_case labels like 'refresh_token_header').
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|password|passwd|db_?pass|jwt_?secret|token)\b\s*[:=]\s*['"](?!(?:<|\$\{|%[a-z]|your[_-]|changeme|example|placeholder|test|dummy|none|null|true|false|\*+))(?![a-z]+(?:_[a-z]+)+['"])([A-Za-z0-9_!@#$%^&*+=.:/-]{8,})['"]"""
)
ENV_SECRET_RE = re.compile(
    r"""(?im)^[ \t]*(?:export[ \t]+)?(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|DB_PASS|SECRET|API_?KEY|ACCESS_?KEY|AUTH_?TOKEN|PRIVATE_?KEY|JWT_KEY|JWT_SECRET))\s*=\s*(?!['"]?(?:<|\$\{|your[_-]|changeme|example|placeholder|null|none|true|false|\s*$))['"]?([^\s#'"]{6,})['"]?"""
)
SECRET_FALLBACK_RE = re.compile(
    r"""(?i)\b(?:SECRET|JWT_KEY|JWT_SECRET|API_KEY)\b[^\n;]{0,60}(?:\|\||\?\?|\?:|\bor\b)\s*['"](?!\{|\$\{)([^'"]{6,})['"]"""
)
SECRET_RULE_IDS = {"SEC-SECRET-KEY", "SEC-GENERIC-SECRET", "SEC-ENV-SECRET", "SEC-DB-DSN", "SEC-PRIVKEY", "SEC-SECRET-FALLBACK"}
MULTILINE_RULE_IDS = {"SEC-SQL-RAW", "SEC-CMD-EXEC", "SEC-MASS-ASSIGN", "SEC-MASS-ASSIGN-JS", "SEC-IOS-ATS-BYPASS"}
MAX_FILE_BYTES = 512_000
MAX_FINDINGS = 600

RULES: list[tuple[str, str, str, str, re.Pattern[str], set[str] | None]] = [
    ("CRITICAL", "SEC-SECRET-KEY", "CWE-798", "Potential hardcoded API/cloud secret or JWT",
     re.compile(r"(sk-[a-zA-Z0-9_-]{16,}|pk_live_[a-zA-Z0-9]{12,}|AIza[0-9A-Za-z_-]{25,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk_live_[a-zA-Z0-9]{16,}|whsec_[a-zA-Z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})"), None),
    ("HIGH", "SEC-GENERIC-SECRET", "CWE-798", "Potential hardcoded secret/password/token assignment",
     GENERIC_SECRET_ASSIGN_RE, None),
    ("HIGH", "SEC-ENV-SECRET", "CWE-798", "Unquoted secret/password assignment in .env file",
     ENV_SECRET_RE, {".env"}),
    ("CRITICAL", "SEC-DB-DSN", "CWE-798", "Database connection string with embedded credentials",
     re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+"), None),
    ("CRITICAL", "SEC-PRIVKEY", "CWE-798", "Private key header embedded in source",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), None),
    ("HIGH", "SEC-SQL-RAW", "CWE-89", "Raw SQL call with possible variable interpolation",
     re.compile(r"(?:DB::raw|whereRaw|selectRaw|orderByRaw|execute)\s*\([^)]*(?:\$[a-zA-Z_]|f['\"]|\+\s*[a-zA-Z_]|\.format\s*\(|['\"][^'\"]*%[sd]['\"]\s*%)"), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-CMD-EXEC", "CWE-78", "Shell/command execution call",
     re.compile(r"(?:(?<![.\w])(?<!def\s)(?:shell_exec|passthru|proc_open|exec|system)\s*\()"), {".php", ".js", ".ts"}),
    ("HIGH", "SEC-EVAL", "CWE-95", "Dynamic eval/unserialize call",
     re.compile(r"\b(?:eval|unserialize|pickle\.loads)\s*\(|\byaml\.load\s*\((?![^\n)]*SafeLoader)"), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-TENANT-BYPASS", "CWE-639", "Global scope bypass (verify tenant isolation)",
     re.compile(r"\bwithoutGlobalScope(?:s)?\s*\("), {".php"}),
    ("HIGH", "SEC-MASS-ASSIGN", "CWE-915", "Unfiltered request->all() passed to create/update/fill",
     re.compile(r"(?:create|update|fill)\s*\(\s*\$request->all\s*\(\s*\)"), {".php"}),
    ("HIGH", "SEC-MASS-ASSIGN-JS", "CWE-915", "Unfiltered req.body spread/passed directly into DB write",
     re.compile(r"(?:\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body))"), {".js", ".ts"}),
    ("HIGH", "SEC-SECRET-FALLBACK", "CWE-798", "Hardcoded fallback secret/JWT key in code",
     SECRET_FALLBACK_RE, {".js", ".ts", ".php", ".py"}),
    ("HIGH", "SEC-WEAK-HASH", "CWE-328", "Weak hash (MD5/SHA1) near password/token context or hashlib call",
     re.compile(r"\b(?:md5|sha1)\s*\([^)]*(?:pass|pwd|secret|token)|\bhashlib\.(?:md5|sha1)\s*\((?![^\n)]*usedforsecurity\s*=\s*False)", re.IGNORECASE), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-XSS-RAW", "CWE-79", "Unescaped raw HTML rendering sink",
     re.compile(r"(\{!!\s*\$|dangerouslySetInnerHTML|v-html\s*=|innerHTML\s*=)"), {".php", ".js", ".ts", ".jsx", ".tsx"}),
    ("HIGH", "SEC-TLS-BYPASS", "CWE-295", "TLS certificate validation disabled",
     re.compile(r"(badCertificateCallback\s*=\s*\([^)]*\)\s*=>\s*true|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"), None),
    ("HIGH", "SEC-DART-CLEARTEXT", "CWE-319", "Cleartext HTTP endpoint in Flutter code",
     re.compile(r"['\"]http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)[a-zA-Z0-9.-]+"), {".dart"}),
    ("HIGH", "SEC-ANDROID-CLEARTEXT", "CWE-319", "Android cleartext traffic explicitly allowed",
     re.compile(r'(?:android:usesCleartextTraffic|cleartextTrafficPermitted)\s*=\s*["\']true["\']'), {".xml"}),
    ("HIGH", "SEC-IOS-ATS-BYPASS", "CWE-319", "iOS App Transport Security disabled (NSAllowsArbitraryLoads)",
     re.compile(r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>"), {".plist"}),
    ("MEDIUM", "SEC-PREFS-TOKEN", "CWE-312", "Potential sensitive token/secret stored in SharedPreferences",
     re.compile(r"(?:prefs|sharedPreferences)\.set(?:String|Object)\s*\([^)]*(?:token|password|secret|api_?key|jwt)", re.IGNORECASE), {".dart"}),
    ("MEDIUM", "SEC-ANDROID-EXPORTED", "CWE-926", "Android component explicitly exported=true (review intent filter)",
     re.compile(r'android:exported\s*=\s*["\']true["\']'), {".xml"}),
    ("MEDIUM", "SEC-CORS-WILD", "CWE-942", "Wildcard CORS origin configuration",
     re.compile(r"['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*['\"]"), {".php", ".py", ".js", ".ts", ".go"}),
    ("MEDIUM", "SEC-LOG-SENSITIVE", "CWE-532", "Debug print/log interpolating token/password/secret",
     re.compile(r"\b(?:print|debugPrint|console\.log|Log::info|logger\.info)\s*\([^)]*(?:\$[a-zA-Z_]*(?:token|password|secret|api_?key)|[,+]\s*(?:token|password|secret|authorization|api_?key)|\$\{[^}]*(?:token|password|secret|api_?key)|\{[a-zA-Z_]*(?:token|password|secret|api_?key))", re.IGNORECASE), {".dart", ".js", ".ts", ".php", ".py"}),
    ("LOW", "SEC-APP-DEBUG", "CWE-489", "Debug mode enabled or hardcoded true",
     re.compile(r"(?:APP_DEBUG\s*=\s*true|DEBUG\s*=\s*True|debugShowCheckedModeBanner\s*:\s*true)"), {".env", ".py", ".dart"}),
]


def _mask_val(val: str) -> str:
    if len(val) <= 10:
        return "<REDACTED>"
    return f"{val[:2]}...<REDACTED>"


def redact(line: str, is_env: bool = False) -> str:
    def _mask(match: re.Match[str]) -> str:
        return _mask_val(match.group(0))

    def _mask_group1(match: re.Match[str]) -> str:
        start = match.start(1) - match.start(0)
        end = match.end(1) - match.start(0)
        full = match.group(0)
        val = match.group(1)
        return full[:start] + _mask_val(val) + full[end:]

    cleaned = SECRET_VALUE_RE.sub(_mask, line.strip())
    cleaned = GENERIC_SECRET_ASSIGN_RE.sub(_mask_group1, cleaned)
    cleaned = SECRET_FALLBACK_RE.sub(_mask_group1, cleaned)
    if is_env:
        cleaned = ENV_SECRET_RE.sub(_mask_group1, cleaned)
    if "PRIVATE KEY" in cleaned:
        return "<REDACTED_PRIVATE_KEY_HEADER>"
    return cleaned[:160]


def _python_string_lines(tree: ast.AST) -> set[int]:
    """Return 1-indexed line numbers covered purely by standalone Python string/docstring statements."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            start = getattr(node, "lineno", None)
            end = getattr(node, "end_lineno", start)
            if start is not None and end is not None:
                lines.update(range(start, end + 1))
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            start = getattr(node.value, "lineno", None)
            end = getattr(node.value, "end_lineno", start)
            if start is not None and end is not None:
                lines.update(range(start, end + 1))
    return lines


def _scan_python_cmd_ast(tree: ast.AST, f_rel: str) -> list[dict[str, Any]]:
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
    hits: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in os_funcs
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in os_mod_aliases
        ) or (isinstance(node.func, ast.Name) and node.func.id in os_aliases):
            os_name = f"{node.func.value.id}.{node.func.attr}" if isinstance(node.func, ast.Attribute) else node.func.id
            hits.append({
                "severity": "HIGH",
                "rule": "SEC-CMD-EXEC",
                "cwe": "CWE-78",
                "description": f"AST: {os_name}() executes through a shell",
                "file": f_rel,
                "line": node.lineno,
                "snippet": f"{os_name}(...)",
            })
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
                    hits.append({
                        "severity": "HIGH",
                        "rule": "SEC-CMD-EXEC",
                        "cwe": "CWE-78",
                        "description": "AST: subprocess called with non-false shell argument",
                        "file": f_rel,
                        "line": node.lineno,
                        "snippet": f"{fn_name}(..., shell=...)",
                    })
    return hits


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


def scan_repo(repo: Path, excludes: set[str] | None = None) -> dict[str, Any]:
    extra_excludes = excludes or set()
    findings: list[dict[str, Any]] = []
    seen_multiline: set[tuple[str, str, int]] = set()
    sev_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    files_scanned = 0
    skipped_oversized = 0
    skipped_gitignored_env = 0
    truncated = 0

    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and d not in extra_excludes]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            is_env = fname.startswith(".env") and not fname.endswith(".example")
            if ext not in SCAN_EXTS and not is_env:
                continue
            if fname.endswith((".g.dart", ".freezed.dart", ".min.js", ".lock")):
                continue
            f_rel = fpath.relative_to(repo).as_posix()
            if is_env and _is_gitignored(repo, f_rel):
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
            is_test = bool(set(Path(f_rel).parts).intersection({"tests", "test", "spec", "__tests__", "fixtures"}))
            lines = text.splitlines()
            py_tree: ast.AST | None = None
            py_str_lines: set[int] = set()
            if ext == ".py" and not is_env and not is_test:
                try:
                    py_tree = ast.parse(text)
                    py_str_lines = _python_string_lines(py_tree)
                except SyntaxError:
                    py_tree = None
                if py_tree is not None:
                    for h in _scan_python_cmd_ast(py_tree, f_rel):
                        sev_counts[h["severity"]] += 1
                        rule_counts[h["rule"]] += 1
                        if len(findings) < MAX_FINDINGS:
                            findings.append(h)
                        else:
                            truncated += 1
            for i, line in enumerate(lines, start=1):
                stripped = line.strip()
                is_comment = stripped.startswith(("//", "#", "/*", "*"))
                for sev, rule_id, cwe, desc, pat, exts in RULES:
                    if rule_id in MULTILINE_RULE_IDS:
                        continue
                    if exts is not None and ext not in exts and not (is_env and ".env" in exts):
                        continue
                    # Never skip comments or test dirs for critical secret/key rules.
                    if rule_id not in SECRET_RULE_IDS:
                        if is_comment or is_test or "re.compile(" in line:
                            continue
                    if pat.search(line):
                        sev_counts[sev] += 1
                        rule_counts[rule_id] += 1
                        if len(findings) < MAX_FINDINGS:
                            findings.append({
                                "severity": sev,
                                "rule": rule_id,
                                "cwe": cwe,
                                "description": desc,
                                "file": f_rel,
                                "line": i,
                                "snippet": redact(line, is_env=is_env),
                            })
                        else:
                            truncated += 1

            # Multi-line scan for SQL interpolation, command exec, mass assignment, and iOS ATS bypass.
            if not is_env and not is_test:
                for sev, rule_id, cwe, desc, pat, exts in RULES:
                    if rule_id not in MULTILINE_RULE_IDS:
                        continue
                    if exts is not None and ext not in exts:
                        continue
                    for m in pat.finditer(text):
                        line_no = text.count("\n", 0, m.start()) + 1
                        if ext == ".py" and rule_id == "SEC-SQL-RAW" and line_no in py_str_lines:
                            continue
                        line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                        if line_text.strip().startswith(("//", "#", "/*", "*")) or "re.compile(" in line_text:
                            continue
                        key = (rule_id, f_rel, line_no)
                        if key in seen_multiline:
                            continue
                        seen_multiline.add(key)
                        sev_counts[sev] += 1
                        rule_counts[rule_id] += 1
                        if len(findings) < MAX_FINDINGS:
                            findings.append({
                                "severity": sev,
                                "rule": rule_id,
                                "cwe": cwe,
                                "description": desc,
                                "file": f_rel,
                                "line": line_no,
                                "snippet": redact(m.group(0).replace("\n", " ")),
                            })
                        else:
                            truncated += 1

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["file"], x["line"]))

    return {
        "schema": "driftkit.sec.v1",
        "repo_root": str(repo),
        "summary": {
            "files_scanned": files_scanned,
            "skipped_oversized_files": skipped_oversized,
            "skipped_gitignored_env": skipped_gitignored_env,
            "findings_total": sum(sev_counts.values()),
            "findings_returned": len(findings),
            "findings_truncated": truncated,
            "by_severity": dict(sev_counts),
            "by_rule": dict(rule_counts.most_common()),
        },
        "findings": findings,
    }


def _finding_fingerprint(item: dict[str, Any]) -> str:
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
    path.write_text(json.dumps({"schema": "driftkit.baseline.v1", "count": len(fps), "fingerprints": fps}, indent=2), encoding="utf-8")


def _to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in report.get("findings", []):
        rule_id = str(item.get("rule", "SEC-UNKNOWN"))
        desc = str(item.get("description", rule_id))
        level = level_map.get(str(item.get("severity", "MEDIUM")).upper(), "warning")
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
                    "name": "driftkit-sec",
                    "informationUri": "https://github.com/rajamsaddqiue/driftkit",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run secret-redacting static security sweep.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low"), default="none", help="Exit 2 when findings at or above this severity exist")
    parser.add_argument("--baseline", default="", help="Baseline JSON path to suppress known existing findings")
    parser.add_argument("--save-baseline", default="", help="Save current findings as a baseline JSON and exit 0")
    parser.add_argument("--format", choices=("json", "sarif"), default="json", help="Primary output format")
    parser.add_argument("--sarif-out", default="", help="Optional extra SARIF 2.1.0 output path")
    parser.add_argument("--out", default="_audit/sec-index.json", help="Output path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    report = scan_repo(repo, excludes=set(args.exclude))
    for item in report["findings"]:
        item["fingerprint"] = _finding_fingerprint(item)

    if args.save_baseline:
        b_path = Path(args.save_baseline)
        if not b_path.is_absolute():
            b_path = repo / b_path
        _save_baseline(report["findings"], b_path)
        print(f"[drift-sec] saved baseline ({len(report['findings'])} finding(s)) -> {b_path}")
        return 0

    baseline_suppressed = 0
    if args.baseline:
        b_path = Path(args.baseline)
        if not b_path.is_absolute():
            b_path = repo / b_path
        known = _load_baseline(b_path)
        if known:
            kept = [x for x in report["findings"] if x["fingerprint"] not in known]
            baseline_suppressed = len(report["findings"]) - len(kept)
            report["findings"] = kept
            new_sev: Counter[str] = Counter(x["severity"] for x in kept)
            new_rules: Counter[str] = Counter(x["rule"] for x in kept)
            report["summary"]["findings_total"] = len(kept)
            report["summary"]["findings_returned"] = len(kept)
            report["summary"]["by_severity"] = dict(new_sev)
            report["summary"]["by_rule"] = dict(new_rules.most_common())
    report["summary"]["baseline_suppressed_count"] = baseline_suppressed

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
    print(f"[drift-sec] scanned {s['files_scanned']} files in {repo}")
    if args.baseline:
        print(f"  baseline_suppressed={baseline_suppressed}")
    print(f"  findings={s['findings_total']} by_severity={s['by_severity']}")
    print(f"  wrote: {out_path}")
    if args.fail_on != "none":
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        thresh = rank[args.fail_on]
        if any(rank.get(sev.lower(), 9) <= thresh and count > 0 for sev, count in s["by_severity"].items()):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
