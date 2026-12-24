#!/usr/bin/env python3
"""Deterministic, secret-redacting static security sweep for Backend + Flutter."""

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

# Require >=16 chars AND at least one digit (avoids flagging plain snake_case identifiers like 'session_secret_key').
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|password|passwd|db_?pass|jwt_?secret|token)\b\s*[:=]\s*['"](?!(?:<|\$\{|%[a-z]|your[_-]|changeme|example|placeholder|test|dummy|none|null|true|false))(?=[A-Za-z0-9_!@#$%^&*+=.:/-]*\d)(?=[A-Za-z0-9_!@#$%^&*+=.:/-]*[A-Za-z])([A-Za-z0-9_!@#$%^&*+=.:/-]{16,})['"]"""
)
SECRET_FALLBACK_RE = re.compile(
    r"""(?i)\b(?:SECRET|JWT_KEY|JWT_SECRET|API_KEY)\b[^\n;'"]{0,40}(?:\|\||\?\?|\?:)\s*['"](?!\{|\$\{)([^'"]{6,})['"]"""
)
SECRET_RULE_IDS = {"SEC-SECRET-KEY", "SEC-GENERIC-SECRET", "SEC-DB-DSN", "SEC-PRIVKEY", "SEC-SECRET-FALLBACK"}
MULTILINE_RULE_IDS = {"SEC-SQL-RAW", "SEC-CMD-EXEC"}
MAX_FILE_BYTES = 512_000
MAX_FINDINGS = 600

RULES: list[tuple[str, str, str, str, re.Pattern[str], set[str] | None]] = [
    ("CRITICAL", "SEC-SECRET-KEY", "CWE-798", "Potential hardcoded API/cloud secret or JWT",
     re.compile(r"(sk-[a-zA-Z0-9_-]{16,}|AIza[0-9A-Za-z_-]{25,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk_live_[a-zA-Z0-9]{16,}|whsec_[a-zA-Z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})"), None),
    ("HIGH", "SEC-GENERIC-SECRET", "CWE-798", "Potential hardcoded secret/password/token assignment",
     GENERIC_SECRET_ASSIGN_RE, None),
    ("CRITICAL", "SEC-DB-DSN", "CWE-798", "Database connection string with embedded credentials",
     re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+"), None),
    ("CRITICAL", "SEC-PRIVKEY", "CWE-798", "Private key header embedded in source",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), None),
    ("HIGH", "SEC-SQL-RAW", "CWE-89", "Raw SQL call with possible variable interpolation",
     re.compile(r"(?:DB::raw|whereRaw|selectRaw|orderByRaw|execute)\s*\([^)]*(?:\$[a-zA-Z_]|f['\"]|\+\s*[a-zA-Z_])"), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-CMD-EXEC", "CWE-78", "Shell/command execution call",
     re.compile(r"(?:(?<![.\w])(?<!def\s)(?:shell_exec|passthru|proc_open|exec|system)\s*\(|os\.system\s*\(|subprocess\.(?:Popen|call|run)\s*\(\s*(?!\[|\()[^,)\s]+|subprocess\.(?:Popen|call|run)\s*\([^)]*shell\s*=\s*True|subprocess\.(?:Popen|call|run)\s*\(\s*[\[(]\s*['\"][^'\"]+['\"]\s*,\s*[a-zA-Z_][a-zA-Z0-9_]*)"), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-EVAL", "CWE-95", "Dynamic eval/unserialize call",
     re.compile(r"\b(?:eval|unserialize|pickle\.loads|yaml\.load)\s*\("), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-TENANT-BYPASS", "CWE-639", "Global scope bypass (verify tenant isolation)",
     re.compile(r"\bwithoutGlobalScope(?:s)?\s*\("), {".php"}),
    ("HIGH", "SEC-MASS-ASSIGN", "CWE-915", "Unfiltered request->all() passed to create/update/fill",
     re.compile(r"(?:create|update|fill)\s*\(\s*\$request->all\s*\(\s*\)"), {".php"}),
    ("HIGH", "SEC-MASS-ASSIGN-JS", "CWE-915", "Unfiltered req.body spread/passed directly into DB write",
     re.compile(r"(?:\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body))"), {".js", ".ts"}),
    ("HIGH", "SEC-SECRET-FALLBACK", "CWE-798", "Hardcoded fallback secret/JWT key in code",
     SECRET_FALLBACK_RE, {".js", ".ts", ".php", ".py"}),
    ("HIGH", "SEC-WEAK-HASH", "CWE-328", "Weak hash (MD5/SHA1) near password/token context",
     re.compile(r"\b(?:md5|sha1)\s*\([^)]*(?:pass|pwd|secret|token)", re.IGNORECASE), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-XSS-RAW", "CWE-79", "Unescaped raw HTML rendering sink",
     re.compile(r"(\{!!\s*\$|dangerouslySetInnerHTML|v-html\s*=|innerHTML\s*=)"), {".php", ".js", ".ts", ".jsx", ".tsx"}),
    ("HIGH", "SEC-TLS-BYPASS", "CWE-295", "TLS certificate validation disabled",
     re.compile(r"(badCertificateCallback\s*=\s*\([^)]*\)\s*=>\s*true|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"), None),
    ("HIGH", "SEC-DART-CLEARTEXT", "CWE-319", "Cleartext HTTP endpoint in Flutter code",
     re.compile(r"['\"]http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)[a-zA-Z0-9.-]+"), {".dart"}),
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


def redact(line: str) -> str:
    def _mask(match: re.Match[str]) -> str:
        val = match.group(0)
        return f"{val[:4]}...<REDACTED>"

    def _mask_group1(match: re.Match[str]) -> str:
        start = match.start(1) - match.start(0)
        end = match.end(1) - match.start(0)
        full = match.group(0)
        val = match.group(1)
        return full[:start] + f"{val[:4]}...<REDACTED>" + full[end:]

    cleaned = SECRET_VALUE_RE.sub(_mask, line.strip())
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
            is_test = bool(set(Path(f_rel).parts).intersection({"tests", "test"}))
            lines = text.splitlines()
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
                                "snippet": redact(line),
                            })
                        else:
                            truncated += 1

            # Multi-line scan for SQL interpolation and shell/command execution rules.
            if not is_env and not is_test:
                for sev, rule_id, cwe, desc, pat, exts in RULES:
                    if rule_id not in MULTILINE_RULE_IDS:
                        continue
                    if exts is not None and ext not in exts:
                        continue
                    for m in pat.finditer(text):
                        line_no = text.count("\n", 0, m.start()) + 1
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Run secret-redacting static security sweep.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--out", default="_audit/sec-index.json", help="Output JSON path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    report = scan_repo(repo, excludes=set(args.exclude))
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = repo / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    print(f"[drift-sec] scanned {s['files_scanned']} files in {repo}")
    print(f"  findings={s['findings_total']} by_severity={s['by_severity']}")
    print(f"  wrote: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
