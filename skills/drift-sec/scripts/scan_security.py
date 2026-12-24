#!/usr/bin/env python3
"""Deterministic, secret-redacting static security sweep for Backend + Flutter."""

from __future__ import annotations

import argparse
import json
import os
import re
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
    "tests",
    "test",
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
    r"(?i)(sk-[a-z0-9_-]{12,}|pk_live_[a-z0-9]{12,}|sk_live_[a-z0-9]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+)"
)

RULES: list[tuple[str, str, str, str, re.Pattern[str], set[str] | None]] = [
    ("CRITICAL", "SEC-SECRET-KEY", "CWE-798", "Potential hardcoded API/cloud secret or JWT",
     re.compile(r"(sk-[a-zA-Z0-9_-]{16,}|AIza[0-9A-Za-z_-]{25,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk_live_[a-zA-Z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})"), None),
    ("CRITICAL", "SEC-DB-DSN", "CWE-798", "Database connection string with embedded credentials",
     re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^\s'\"]+"), None),
    ("CRITICAL", "SEC-PRIVKEY", "CWE-798", "Private key header embedded in source",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), None),
    ("HIGH", "SEC-SQL-RAW", "CWE-89", "Raw SQL call with possible variable interpolation",
     re.compile(r"(?:DB::raw|whereRaw|selectRaw|orderByRaw|execute)\s*\([^)]*(?:\$[a-zA-Z_]|f['\"]|\+\s*[a-zA-Z_])"), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-CMD-EXEC", "CWE-78", "Shell/command execution call",
     re.compile(r"\b(?:shell_exec|passthru|proc_open|exec|system|os\.system|subprocess\.(?:Popen|call|run))\s*\("), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-EVAL", "CWE-95", "Dynamic eval/unserialize call",
     re.compile(r"\b(?:eval|unserialize|pickle\.loads|yaml\.load)\s*\("), {".php", ".py", ".js", ".ts"}),
    ("HIGH", "SEC-TENANT-BYPASS", "CWE-639", "Global scope bypass (verify tenant isolation)",
     re.compile(r"\bwithoutGlobalScope(?:s)?\s*\("), {".php"}),
    ("HIGH", "SEC-MASS-ASSIGN", "CWE-915", "Unfiltered request->all() passed to create/update/fill",
     re.compile(r"(?:create|update|fill)\s*\(\s*\$request->all\s*\(\s*\)"), {".php"}),
    ("HIGH", "SEC-MASS-ASSIGN-JS", "CWE-915", "Unfiltered req.body spread/passed directly into DB write",
     re.compile(r"(?:\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*(?:req\.body|\{\s*\.\.\.req\.body))"), {".js", ".ts"}),
    ("HIGH", "SEC-SECRET-FALLBACK", "CWE-798", "Hardcoded fallback secret/JWT key in code",
     re.compile(r"(?:SECRET|JWT_KEY|API_KEY)\s*(?:\|\||\?\?|\?:)\s*['\"][^'\"]{3,}['\"]"), {".js", ".ts", ".php", ".py"}),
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
    ("MEDIUM", "SEC-LOG-SENSITIVE", "CWE-532", "Debug print/log referencing token/password/secret",
     re.compile(r"\b(?:print|debugPrint|console\.log|Log::info|logger\.info)\s*\([^)]*(?:token|password|secret|authorization|api_?key)", re.IGNORECASE), {".dart", ".js", ".ts", ".php", ".py"}),
    ("LOW", "SEC-APP-DEBUG", "CWE-489", "Debug mode enabled or hardcoded true",
     re.compile(r"(?:APP_DEBUG\s*=\s*true|DEBUG\s*=\s*True|debugShowCheckedModeBanner\s*:\s*true)"), {".env", ".py", ".dart"}),
]


def redact(line: str) -> str:
    def _mask(match: re.Match[str]) -> str:
        val = match.group(0)
        return f"{val[:4]}...<REDACTED>"

    cleaned = SECRET_VALUE_RE.sub(_mask, line.strip())
    if "PRIVATE KEY" in cleaned:
        return "<REDACTED_PRIVATE_KEY_HEADER>"
    return cleaned[:160]


def scan_repo(repo: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    sev_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            is_env = fname.startswith(".env") and not fname.endswith(".example")
            if ext not in SCAN_EXTS and not is_env:
                continue
            if fname.endswith((".g.dart", ".freezed.dart", ".min.js", ".lock")):
                continue
            try:
                if fpath.stat().st_size > 512_000:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            f_rel = fpath.relative_to(repo).as_posix()
            lines = text.splitlines()
            for i, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith(("//", "#", "/*", "*")) and "PRIVATE KEY" not in stripped:
                    continue
                for sev, rule_id, cwe, desc, pat, exts in RULES:
                    if exts is not None and ext not in exts and not (is_env and ".env" in exts):
                        continue
                    if pat.search(line):
                        sev_counts[sev] += 1
                        rule_counts[rule_id] += 1
                        if len(findings) < 600:
                            findings.append({
                                "severity": sev,
                                "rule": rule_id,
                                "cwe": cwe,
                                "description": desc,
                                "file": f_rel,
                                "line": i,
                                "snippet": redact(line),
                            })

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["file"], x["line"]))

    return {
        "schema": "driftkit.sec.v1",
        "repo_root": str(repo),
        "summary": {
            "files_scanned": files_scanned,
            "findings_total": len(findings),
            "by_severity": dict(sev_counts),
            "by_rule": dict(rule_counts.most_common()),
        },
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run secret-redacting static security sweep.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--out", default="_audit/sec-index.json", help="Output JSON path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    report = scan_repo(repo)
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
