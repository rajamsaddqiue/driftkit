#!/usr/bin/env python3
"""Deterministic UI/UX hardcode, theme-token drift, and missing-state scanner."""

from __future__ import annotations

import argparse
import hashlib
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

UI_EXTS = {".dart", ".php", ".html", ".vue", ".jsx", ".tsx", ".css", ".scss", ".svelte", ".astro", ".twig"}

THEME_FILE_HINT = re.compile(r"(?:^|/)(?:app_)?(?:theme|themes|colors?|tokens?|styles?|palette)(?:s|_config|_data)?\.(?:dart|css|scss|ts|js|json|blade\.php)$", re.IGNORECASE)
SCREEN_FILE_HINT = re.compile(r"(screen|page|view|blade\.php)$", re.IGNORECASE)

DART_HEX_RE = re.compile(r"Color\s*\(\s*0x[0-9A-Fa-f]{8}\s*\)")
DART_FIXED_COLOR_RE = re.compile(r"\bColors\.(?:white|black|grey|red|blue|green|orange|purple|yellow|indigo|teal|pink|amber|cyan|brown|deepPurple|blueGrey|deepOrange|lightBlue|lightGreen|lime)(?:Accent)?\b")
WEB_HEX_RE = re.compile(r"(?<!href=[\"'])(?<!url\()(?<![&\w])#[0-9A-Fa-f]{3,8}\b")
WEB_RGB_HSL_RE = re.compile(r"\b(?:rgba?|hsla?)\s*\(\s*\d")
PLACEHOLDER_RE = re.compile(r"(lorem ipsum|example\.(?:com|org)|test@test|foo@bar\.com|john doe|123-456-7890|000-000-0000|coming soon|\bTBD\b|\bTODO:|\bFIXME:)", re.IGNORECASE)
HARDCODE_CURRENCY_RE = re.compile(r"(['\"])(?:(?:\\\$|\$|€|£|₹|Rs\.?)\s*\d|(?:USD|EUR|GBP|PKR|INR|AUD|CAD|SAR|AED)\s+\d)")
DART_ICON_BTN_RE = re.compile(r"IconButton\s*\(")
TOOLTIP_RE = re.compile(r"(tooltip:|semanticLabel:|Semantics\()")

LOADING_HINT = re.compile(r"(\bisLoading\b|CircularProgressIndicator|\bShimmer\b|\bskeleton\b|AsyncValue\.loading|\bloading\s*\?)", re.IGNORECASE)
EMPTY_HINT = re.compile(r"(\bisEmpty\b|\bno\s+(?:data|items|results|records|orders|products)\b|EmptyState|empty_state)", re.IGNORECASE)
ERROR_HINT = re.compile(r"(\bhasError\b|\berrorMessage\b|\bonError\b|AsyncValue\.error|['\"]Retry['\"])", re.IGNORECASE)
DATA_SCREEN_HINT = re.compile(r"(?:\b(?:Future|Stream|FutureBuilder|StreamBuilder|Provider|Bloc|Cubit|http\.|dio\.|fetch\(|useQuery|useEffect|repository|controller|isLoading|hasError|isEmpty)\b|ref\.watch|\b(?:orders|items|products|users)(?:screen|page|view|list)?\b)", re.IGNORECASE)
_CATCH_COMMENT = r"(?://[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*\*/)"
SILENT_CATCH_RE = re.compile(
    rf"\b(?:catch\s*(?:\([^)]*\))?|on\s+[A-Z][A-Za-z0-9_<>]*)\s*\{{\s*(?:{_CATCH_COMMENT}\s*)*\}}"
)
FAKE_DELAY_RE = re.compile(r"\bFuture\.delayed\s*\(")


def scan_repo(repo: Path, excludes: set[str] | None = None) -> dict[str, Any]:
    extra_excludes = excludes or set()
    counts: Counter[str] = Counter()
    hits: list[dict[str, Any]] = []
    screen_checks: list[dict[str, Any]] = []
    theme_files: list[str] = []
    files_scanned = 0
    skipped_oversized = 0
    hits_truncated = 0
    max_file_bytes = 512_000
    max_hits = 500

    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS and d not in extra_excludes]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            if ext not in UI_EXTS:
                continue
            if fname.endswith((".g.dart", ".freezed.dart", ".min.css")):
                continue
            # Only inspect blade templates for .php to avoid scanning backend controllers as UI
            if ext == ".php" and not fname.endswith(".blade.php"):
                continue

            try:
                if fpath.stat().st_size > max_file_bytes:
                    skipped_oversized += 1
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            f_rel = fpath.relative_to(repo).as_posix()
            is_theme_file = bool(THEME_FILE_HINT.search(f_rel))
            if is_theme_file:
                theme_files.append(f_rel)

            lines = text.splitlines()
            file_counts: Counter[str] = Counter()

            def _add_hit(h_type: str, line_no: int, snippet: str) -> None:
                nonlocal hits_truncated
                counts[h_type] += 1
                file_counts[h_type] += 1
                if len(hits) < max_hits:
                    hits.append({"type": h_type, "file": f_rel, "line": line_no, "snippet": snippet[:140]})
                else:
                    hits_truncated += 1

            in_block_comment = False
            for i, line in enumerate(lines, start=1):
                stripped = line.strip()
                if in_block_comment:
                    if "*/" in stripped:
                        in_block_comment = False
                    continue
                if stripped.startswith("/*") and "*/" not in stripped:
                    in_block_comment = True
                    continue
                if stripped.startswith(("//", "/*", "*", "<!--")):
                    continue

                if ext == ".dart" and not is_theme_file:
                    if DART_HEX_RE.search(line):
                        _add_hit("dart_hex_color", i, stripped)
                    elif DART_FIXED_COLOR_RE.search(line):
                        _add_hit("dart_fixed_color", i, stripped)
                elif ext in {".php", ".html", ".vue", ".jsx", ".tsx", ".css", ".scss"} and not is_theme_file:
                    # Skip CSS custom property definitions (--token: ...), HTML anchors, and SVG url(#id) refs.
                    if not re.match(r"^\s*--[a-zA-Z0-9_-]+\s*:", line):
                        if WEB_HEX_RE.search(line):
                            _add_hit("web_hex_color", i, stripped)
                        elif WEB_RGB_HSL_RE.search(line):
                            _add_hit("web_rgb_hsl_color", i, stripped)

                if PLACEHOLDER_RE.search(line):
                    _add_hit("placeholder_or_todo", i, stripped)

                if HARDCODE_CURRENCY_RE.search(line):
                    _add_hit("hardcoded_currency_amount", i, stripped)

                if ext == ".dart" and FAKE_DELAY_RE.search(line):
                    _add_hit("fake_delay_hint", i, stripped)

            # Multi-line silent catch block detection
            for m in SILENT_CATCH_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                _add_hit("silent_catch", line_no, m.group(0).replace("\n", " ").strip())

            if SCREEN_FILE_HINT.search(fname) or ("screens/" in f_rel.lower() or "pages/" in f_rel.lower()):
                has_loading = bool(LOADING_HINT.search(text))
                has_empty = bool(EMPTY_HINT.search(text))
                has_error = bool(ERROR_HINT.search(text))
                likely_static = not bool(DATA_SCREEN_HINT.search(text))
                icon_matches = list(DART_ICON_BTN_RE.finditer(text)) if ext == ".dart" else []
                icon_btns = len(icon_matches)
                icon_missing_tooltip = sum(1 for m in icon_matches if "tooltip:" not in text[m.start():m.start() + 260])
                a11y_labels = len(TOOLTIP_RE.findall(text)) if ext == ".dart" else 0
                missing = [k for k, v in [("loading", has_loading), ("empty", has_empty), ("error", has_error)] if not v]
                screen_checks.append({
                    "file": f_rel,
                    "likely_static": likely_static,
                    "missing_states": missing,
                    "hardcode_count": sum(file_counts.values()),
                    "icon_buttons": icon_btns,
                    "icon_buttons_missing_tooltip": icon_missing_tooltip,
                    "a11y_labels": a11y_labels,
                })

    # Sort worst screens first
    screen_checks.sort(key=lambda s: (len(s["missing_states"]), s["hardcode_count"]), reverse=True)

    return {
        "schema": "driftkit.ux.v1",
        "repo_root": str(repo),
        "summary": {
            "ui_files_scanned": files_scanned,
            "skipped_oversized_files": skipped_oversized,
            "hits_truncated": hits_truncated,
            "theme_files_detected": len(theme_files),
            "screens_profiled": len(screen_checks),
            "issue_counts": dict(counts),
            "screens_missing_all_3_states": sum(1 for s in screen_checks if len(s["missing_states"]) == 3 and not s["likely_static"]),
            "static_screens_excluded_from_state_count": sum(1 for s in screen_checks if s["likely_static"]),
        },
        "theme_files": theme_files[:50],
        "top_screens_to_review": screen_checks[:120],
        "sample_hits": hits,
    }


def _hit_fingerprint(item: dict[str, Any]) -> str:
    raw = f"{item.get('kind', '')}|{item.get('file', '')}|{item.get('snippet', '')}"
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


def _save_baseline(hits: list[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fps = sorted({_hit_fingerprint(h) for h in hits})
    path.write_text(json.dumps({"schema": "driftkit.baseline.v1", "count": len(fps), "fingerprints": fps}, indent=2), encoding="utf-8")


def _to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in report.get("sample_hits", []):
        rule_id = f"UX-{str(item.get('kind', 'ISSUE')).upper()}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"UI triage hit: {item.get('kind', 'issue')}"},
                "defaultConfiguration": {"level": "warning"},
            }
        results.append({
            "ruleId": rule_id,
            "level": "warning",
            "message": {"text": f"{item.get('kind', 'issue')}: {item.get('snippet', '')}"},
            "partialFingerprints": {"primaryLocationLineHash": item.get("fingerprint", _hit_fingerprint(item))},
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
                    "name": "driftkit-ux",
                    "informationUri": "https://github.com/rajamsaddqiue/driftkit",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan UI/UX files for hardcodes, theme drift, and missing states.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--baseline", default="", help="Baseline JSON path to suppress known existing UI hits")
    parser.add_argument("--save-baseline", default="", help="Save current UI hits as a baseline JSON and exit 0")
    parser.add_argument("--format", choices=("json", "sarif"), default="json", help="Primary output format")
    parser.add_argument("--sarif-out", default="", help="Optional extra SARIF 2.1.0 output path")
    parser.add_argument("--out", default="_audit/ux-index.json", help="Output path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise SystemExit(f"Repository path not found: {repo}")

    report = scan_repo(repo, excludes=set(args.exclude))
    for item in report["sample_hits"]:
        item["fingerprint"] = _hit_fingerprint(item)

    if args.save_baseline:
        b_path = Path(args.save_baseline)
        if not b_path.is_absolute():
            b_path = repo / b_path
        _save_baseline(report["sample_hits"], b_path)
        print(f"[drift-ux] saved baseline ({len(report['sample_hits'])} hit(s)) -> {b_path}")
        return 0

    baseline_suppressed = 0
    if args.baseline:
        b_path = Path(args.baseline)
        if not b_path.is_absolute():
            b_path = repo / b_path
        known = _load_baseline(b_path)
        if known:
            kept = [x for x in report["sample_hits"] if x["fingerprint"] not in known]
            baseline_suppressed = len(report["sample_hits"]) - len(kept)
            report["sample_hits"] = kept
            report["summary"]["issue_counts"] = dict(Counter(x.get("kind", "unknown") for x in kept))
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
    print(f"[drift-ux] scanned {s['ui_files_scanned']} UI files in {repo}")
    if args.baseline:
        print(f"  baseline_suppressed={baseline_suppressed}")
    print(f"  theme_files={s['theme_files_detected']} screens={s['screens_profiled']} missing_all_3_states={s['screens_missing_all_3_states']}")
    print(f"  issue_counts={s['issue_counts']}")
    print(f"  wrote: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
