#!/usr/bin/env python3
"""Deterministic Backend <-> Flutter route, payload, RBAC, and mock-data diff scanner."""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import defaultdict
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
    "spec",
    "__tests__",
    "fixtures",
}

LARAVEL_MATCH_RE = re.compile(
    r"Route::match\s*\(\s*\[(?P<verbs>[^\]]+)\]\s*,\s*['\"](?P<path>[^'\"]+)['\"]",
    re.IGNORECASE,
)

BACKEND_ROUTE_PATTERNS = [
    re.compile(
        r"Route::(?P<verb>get|post|put|patch|delete|any|resource|apiResource)\s*\(\s*['\"](?P<path>[^'\"]+)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:app|router|server)\.(?P<verb>get|post|put|patch|delete)\s*\(\s*['\"](?P<path>/[^'\"]*)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"@(?:app|router|bp)\.(?P<verb>get|post|put|patch|delete)\s*\(\s*['\"](?P<path>/[^'\"]*)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"@(?P<verb>Get|Post|Put|Patch|Delete)\s*\(\s*['\"](?P<path>[^'\"]*)['\"]\s*\)"
    ),
]

FLUTTER_CALL_PATTERNS = [
    re.compile(
        r"(?<!\bcache)(?<!\bbox)(?<!\bprefs)(?<!\bmap)(?<!\bstorage)(?<!\bstore)(?<!\bstate)(?<!\bhive)(?<!\bsettings)\.(?P<verb>get|post|put|patch|delete)\s*(?:<[^>]+>)?\s*\(\s*['\"](?P<path>[^'\"]+)['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"Uri\.parse\s*\(\s*['\"][^'\"]*?(?P<path>/api/[^'\"]*)['\"]",
        re.IGNORECASE,
    ),
]

FETCH_CALL_RE = re.compile(r"\bfetch\s*\(\s*['\"`](?P<path>/[^'\"`]+)['\"`]", re.IGNORECASE)
FETCH_METHOD_RE = re.compile(r"\bmethod\s*:\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"]", re.IGNORECASE)

WEB_CLIENT_CALL_PATTERNS = [
    FETCH_CALL_RE,
    re.compile(r"\b(?:axios|api|http)\.(?P<verb>get|post|put|patch|delete)\s*(?:<[^>]+>)?\s*\(\s*['\"`](?P<path>/[^'\"`]+)['\"`]", re.IGNORECASE),
]

LARAVEL_PREFIX_RE = re.compile(r"Route::prefix\s*\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
FLUTTER_FROMJSON_KEY_RE = re.compile(r"\b(?:json|map|data)\s*\??\s*\[\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\]")
BACKEND_ROLE_RE = re.compile(r"(?:role|permission|can|middleware)\s*[:(]\s*['\"]([a-zA-Z0-9_.:|,-]+)['\"]", re.IGNORECASE)
FLUTTER_ROLE_RE = re.compile(r"(?:hasRole|hasPermission|canAccess|role\s*==|permission\s*==)\s*\(?['\"]([a-zA-Z0-9_.:-]+)['\"]", re.IGNORECASE)
MOCK_HINT_RE = re.compile(r"\b(mock|dummy|fakeData|sampleData|placeholderData|TODO.*api|hardcoded|Future\.delayed)\b", re.IGNORECASE)


def walk_files(root: Path, exts: set[str], excludes: set[str] | None = None):
    skip = SKIP_DIRS.union(excludes or set())
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for fname in sorted(filenames):
            if fname.endswith((".g.dart", ".freezed.dart", ".min.js")):
                continue
            p = Path(dirpath) / fname
            if p.suffix.lower() in exts:
                yield p


MAX_FILE_BYTES = 512_000
def _brace_delta(line: str, in_block_comment: bool = False) -> tuple[int, bool]:
    """Count net { / } outside quotes, // comments, and single/multi-line /* ... */ comments."""
    cleaned_parts: list[str] = []
    i = 0
    n = len(line)
    in_quote: str | None = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_quote:
            if ch == "\\":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "/":
            break
        if ch in ("'", '"'):
            in_quote = ch
            i += 1
            continue
        cleaned_parts.append(ch)
        i += 1
    cleaned = "".join(cleaned_parts)
    return cleaned.count("{") - cleaned.count("}"), in_block_comment


def read_text_safe(path: Path, max_bytes: int = MAX_FILE_BYTES) -> tuple[str, bool]:
    try:
        if path.stat().st_size > max_bytes:
            return "", True
        return path.read_text(encoding="utf-8", errors="ignore"), False
    except OSError:
        return "", False


def normalize_api_path(raw: str) -> str:
    p = raw.strip()
    # Strip scheme/host or Dart string interpolation prefix before first /
    p = re.sub(r"^https?://[^/]+", "", p)
    p = re.sub(r"^\$[a-zA-Z0-9_.]+\s*", "", p)
    p = re.sub(r"^\$\{[^}]+\}\s*", "", p)
    p = p.split("?", 1)[0].split("#", 1)[0]
    if not p.startswith("/"):
        p = "/" + p
    # Normalize dynamic segments
    p = re.sub(r"\$\{[^}]+\}", "{param}", p)
    p = re.sub(r"\$[a-zA-Z_][a-zA-Z0-9_]*", "{param}", p)
    p = re.sub(r"\{[^}]+\}", "{param}", p)
    p = re.sub(r"<[^>]+>", "{param}", p)
    p = re.sub(r":[a-zA-Z_][a-zA-Z0-9_]*", "{param}", p)
    p = re.sub(r"/+", "/", p)
    # Strip bare /api prefix but preserve version segments (/v1, /v2) so version drift is caught.
    p = re.sub(r"^/api(?=/|$)", "", p, flags=re.IGNORECASE)
    if not p:
        p = "/"
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p.lower()


def _extract_fetch_verb(text: str, after_url_idx: int) -> str:
    """Extract method from a brace-balanced fetch(url, { ... }) options object."""
    rest = text[after_url_idx:]
    m_comma = re.match(r"\s*,\s*\{", rest)
    if not m_comma:
        return "GET"
    start = m_comma.end() - 1
    depth = 0
    end = len(rest)
    in_quote: str | None = None
    for idx in range(start, len(rest)):
        ch = rest[idx]
        if in_quote:
            if ch == "\\":
                continue
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = idx + 1
                break
    opts = rest[start:end]
    mm = FETCH_METHOD_RE.search(opts)
    return mm.group(1).upper() if mm else "GET"


def discover_roots(repo: Path) -> tuple[Path | None, Path | None, list[Path], list[Path]]:
    flutter_candidates: list[Path] = []
    backend_candidates: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(repo):
        cur = Path(dirpath)
        depth = len(cur.relative_to(repo).parts)
        if depth > 3:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        if "pubspec.yaml" in filenames:
            text, _ = read_text_safe(cur / "pubspec.yaml")
            if "flutter:" in text:
                flutter_candidates.append(cur)
        elif "package.json" in filenames and not (cur / "routes").is_dir():
            pkg_text, _ = read_text_safe(cur / "package.json")
            if any(fw in pkg_text for fw in ('"react"', '"next"', '"vue"', '"svelte"', '"react-native"', '"@angular/core"')):
                flutter_candidates.append(cur)
        has_next_api = (cur / "app" / "api").is_dir() or (cur / "src" / "app" / "api").is_dir() or (cur / "pages" / "api").is_dir()
        if (
            "composer.json" in filenames
            or "manage.py" in filenames
            or "go.mod" in filenames
            or ("package.json" in filenames and ((cur / "routes").is_dir() or has_next_api))
        ):
            backend_candidates.append(cur)

    be_root = backend_candidates[0] if backend_candidates else None
    fl_root = flutter_candidates[0] if flutter_candidates else None
    return be_root, fl_root, backend_candidates[1:], flutter_candidates[1:]


NEXT_ROUTE_HANDLER_RE = re.compile(
    r"\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b"
)


def _nextjs_route_path(f_rel: str) -> str | None:
    """Derive '/api/...' route path from Next.js App Router route.{ts,js} files."""
    m = re.search(r"(?:^|/)(?:src/)?app(/api(?:/.*)?)/route\.(?:ts|js|tsx|jsx)$", f_rel)
    if not m:
        return None
    p = m.group(1)
    # Convert [id] / [...slug] segments to {id} / {slug}
    p = re.sub(r"\[\.\.\.([^\]]+)\]", r"{\1}", p)
    p = re.sub(r"\[([^\]]+)\]", r"{\1}", p)
    return p or "/api"


def scan_backend(backend_root: Path, repo_root: Path, excludes: set[str] | None = None) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    roles: set[str] = set()
    skipped_oversized = 0
    exts = {".php", ".py", ".js", ".ts", ".go", ".rb"}

    for fpath in walk_files(backend_root, exts, excludes=excludes):
        f_rel = fpath.relative_to(repo_root).as_posix()
        text, was_oversized = read_text_safe(fpath)
        if was_oversized:
            skipped_oversized += 1
            continue
        if not text:
            continue
        lines = text.splitlines()

        next_path = _nextjs_route_path(f_rel)
        if next_path is not None:
            for i, line in enumerate(lines, start=1):
                nm = NEXT_ROUTE_HANDLER_RE.search(line)
                if nm:
                    verb = nm.group(1).upper()
                    endpoints.append({
                        "verb": verb,
                        "raw_path": next_path,
                        "norm_path": normalize_api_path(next_path),
                        "norm_raw": normalize_api_path(next_path),
                        "file": f_rel,
                        "line": i,
                    })

        is_route_like = "route" in f_rel.lower() or fpath.suffix.lower() in {".py", ".js", ".ts", ".jsx", ".tsx", ".go"}
        prefix_stack: list[tuple[str, int]] = []
        brace_depth = 0
        in_block_comment = False
        if is_route_like:
            for i, line in enumerate(lines, start=1):
                pm = LARAVEL_PREFIX_RE.search(line)
                if pm:
                    prefix_stack.append((pm.group(1).strip("/"), brace_depth))
                active_prefix = "/".join(p for p, _ in prefix_stack if p)
                for mm in LARAVEL_MATCH_RE.finditer(line):
                    raw = mm.group("path")
                    if raw.startswith(("http://", "https://")):
                        continue
                    verbs = re.findall(r"[A-Za-z]+", mm.group("verbs"))
                    combined = (
                        f"/{active_prefix}/{raw.lstrip('/')}"
                        if active_prefix and not raw.startswith(("/api", "/" + active_prefix))
                        else raw
                    )
                    for v in verbs:
                        endpoints.append({
                            "verb": v.upper(),
                            "raw_path": raw,
                            "norm_path": normalize_api_path(combined),
                            "norm_raw": normalize_api_path(raw),
                            "file": f_rel,
                            "line": i,
                        })
                for pat in BACKEND_ROUTE_PATTERNS:
                    for m in pat.finditer(line):
                        verb = m.group("verb").upper()
                        raw = m.group("path")
                        if raw.startswith(("http://", "https://")):
                            continue
                        combined = (
                            f"/{active_prefix}/{raw.lstrip('/')}"
                            if active_prefix and not raw.startswith(("/api", "/" + active_prefix))
                            else raw
                        )
                        endpoints.append({
                            "verb": verb,
                            "raw_path": raw,
                            "norm_path": normalize_api_path(combined),
                            "norm_raw": normalize_api_path(raw),
                            "file": f_rel,
                            "line": i,
                        })
                delta, in_block_comment = _brace_delta(line, in_block_comment)
                brace_depth += delta
                while prefix_stack and brace_depth <= prefix_stack[-1][1]:
                    prefix_stack.pop()

        for m in BACKEND_ROLE_RE.finditer(text):
            token = m.group(1).strip()
            if 2 <= len(token) <= 48 and not token.startswith("http"):
                roles.add(token)

    return {
        "root": backend_root.relative_to(repo_root).as_posix() or ".",
        "endpoints": endpoints,
        "role_tokens": sorted(roles)[:150],
        "skipped_oversized_files": skipped_oversized,
    }


def scan_flutter(flutter_root: Path, repo_root: Path, excludes: set[str] | None = None) -> dict[str, Any]:
    calls: list[dict[str, Any]] = []
    json_keys: dict[str, list[str]] = defaultdict(list)
    roles: set[str] = set()
    mock_hints: list[dict[str, Any]] = []
    skipped_oversized = 0

    lib_dir = flutter_root / "lib" if (flutter_root / "lib").is_dir() else (flutter_root / "src" if (flutter_root / "src").is_dir() else flutter_root)
    is_flutter = (flutter_root / "pubspec.yaml").is_file()
    client_exts = {".dart"} if is_flutter else {".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte"}
    active_patterns = FLUTTER_CALL_PATTERNS if is_flutter else WEB_CLIENT_CALL_PATTERNS
    for fpath in walk_files(lib_dir, client_exts, excludes=excludes):
        f_rel = fpath.relative_to(repo_root).as_posix()
        text, was_oversized = read_text_safe(fpath)
        if was_oversized:
            skipped_oversized += 1
            continue
        if not text:
            continue
        lines = text.splitlines()

        line_offset = 0
        for i, line in enumerate(lines, start=1):
            for pat in active_patterns:
                matched_line = False
                for m in pat.finditer(line):
                    raw = m.group("path")
                    if len(raw) < 2 or " " in raw or raw.startswith(("package:", "assets/")):
                        continue
                    if "/" not in raw:
                        continue
                    if pat is FETCH_CALL_RE:
                        verb = _extract_fetch_verb(text, line_offset + m.end())
                    else:
                        verb = (m.groupdict().get("verb") or "GET").upper()
                    calls.append({
                        "verb": verb,
                        "raw_path": raw,
                        "norm_path": normalize_api_path(raw),
                        "file": f_rel,
                        "line": i,
                    })
                    matched_line = True
                if matched_line:
                    break
            line_offset += len(line) + 1

            if MOCK_HINT_RE.search(line):
                stripped = line.strip()
                mock_hints.append({
                    "file": f_rel,
                    "line": i,
                    "is_comment": stripped.startswith(("//", "/*", "*")),
                    "snippet": stripped[:140],
                })

        for m in FLUTTER_FROMJSON_KEY_RE.finditer(text):
            key = m.group(1)
            if f_rel not in json_keys[key] and len(json_keys[key]) < 5:
                json_keys[key].append(f_rel)

        for m in FLUTTER_ROLE_RE.finditer(text):
            roles.add(m.group(1))

    return {
        "root": flutter_root.relative_to(repo_root).as_posix() or ".",
        "calls": calls,
        "fromjson_keys_count": len(json_keys),
        "fromjson_keys": dict(sorted(json_keys.items())[:300]),
        "role_tokens": sorted(roles)[:150],
        "mock_hints": mock_hints[:120],
        "mock_hints_total": len(mock_hints),
        "skipped_oversized_files": skipped_oversized,
    }


def diff_endpoints(be_eps: list[dict[str, Any]], fl_calls: list[dict[str, Any]]) -> dict[str, Any]:
    be_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in be_eps:
        be_by_path[e["norm_path"]].append(e)
        if e["norm_raw"] != e["norm_path"]:
            be_by_path[e["norm_raw"]].append(e)

    fl_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in fl_calls:
        fl_by_path[c["norm_path"]].append(c)

    matched = []
    verb_mismatches = []
    flutter_only = []
    matched_be_keys: set[str] = set()

    for npath, fitems in sorted(fl_by_path.items()):
        if npath in be_by_path:
            matched_be_keys.add(npath)
            bitems = be_by_path[npath]
            bverbs = {b["verb"] for b in bitems}
            fverbs = {f["verb"] for f in fitems}
            if bverbs.intersection(fverbs) or "ANY" in bverbs or "RESOURCE" in bverbs or "APIRESOURCE" in bverbs:
                matched.append({
                    "norm_path": npath,
                    "backend": f"{bitems[0]['verb']} {bitems[0]['file']}:{bitems[0]['line']}",
                    "flutter": f"{fitems[0]['verb']} {fitems[0]['file']}:{fitems[0]['line']}",
                })
            else:
                verb_mismatches.append({
                    "norm_path": npath,
                    "backend_verbs": sorted(bverbs),
                    "flutter_verbs": sorted(fverbs),
                    "backend_ref": f"{bitems[0]['file']}:{bitems[0]['line']}",
                    "flutter_ref": f"{fitems[0]['file']}:{fitems[0]['line']}",
                })
        else:
            flutter_only.append({
                "norm_path": npath,
                "verb": fitems[0]["verb"],
                "raw_path": fitems[0]["raw_path"],
                "ref": f"{fitems[0]['file']}:{fitems[0]['line']}",
            })

    backend_only = []
    seen_be: set[tuple[str, str]] = set()
    for e in be_eps:
        key = (e["verb"], e["norm_path"])
        if e["norm_path"] not in matched_be_keys and e["norm_raw"] not in matched_be_keys and key not in seen_be:
            seen_be.add(key)
            backend_only.append({
                "norm_path": e["norm_path"],
                "verb": e["verb"],
                "raw_path": e["raw_path"],
                "ref": f"{e['file']}:{e['line']}",
            })

    return {
        "matched": matched,
        "verb_mismatches": verb_mismatches,
        "flutter_only": flutter_only,
        "backend_only": backend_only,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Backend API routes against Flutter API calls and RBAC.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository root path")
    parser.add_argument("--backend", default="", help="Optional explicit backend subdir/path")
    parser.add_argument("--flutter", "--client", dest="flutter", default="", help="Optional explicit Flutter or Web/RN client subdir/path")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--out", default="_audit/sync-index.json", help="Output JSON path")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    excludes = set(args.exclude)
    auto_be, auto_fl, extra_be, extra_fl = discover_roots(repo)
    be_root = (repo / args.backend).resolve() if args.backend else auto_be
    fl_root = (repo / args.flutter).resolve() if args.flutter else auto_fl

    report: dict[str, Any] = {
        "schema": "driftkit.sync.v1",
        "repo_root": str(repo),
        "backend_root": str(be_root) if be_root else None,
        "flutter_root": str(fl_root) if fl_root else None,
        "other_backend_candidates": [str(p.relative_to(repo).as_posix()) for p in extra_be],
        "other_client_candidates": [str(p.relative_to(repo).as_posix()) for p in extra_fl],
    }

    be_data = scan_backend(be_root, repo, excludes=excludes) if be_root and be_root.is_dir() else {"endpoints": [], "role_tokens": [], "skipped_oversized_files": 0}
    fl_data = scan_flutter(fl_root, repo, excludes=excludes) if fl_root and fl_root.is_dir() else {"calls": [], "role_tokens": [], "mock_hints": [], "mock_hints_total": 0, "fromjson_keys": {}, "fromjson_keys_count": 0, "skipped_oversized_files": 0}
    diff = diff_endpoints(be_data["endpoints"], fl_data["calls"])

    if not be_root and not fl_root:
        status = "ROOTS_NOT_FOUND"
    elif not be_root:
        status = "MISSING_BACKEND"
    elif not fl_root:
        status = "MISSING_FLUTTER"
    else:
        status = "OK"

    report["summary"] = {
        "status": status,
        "backend_endpoints_raw": len(be_data["endpoints"]),
        "flutter_calls_raw": len(fl_data["calls"]),
        "matched": len(diff["matched"]),
        "verb_mismatches": len(diff["verb_mismatches"]),
        "flutter_only": len(diff["flutter_only"]),
        "backend_only": len(diff["backend_only"]),
        "flutter_fromjson_keys": fl_data["fromjson_keys_count"],
        "fromjson_note": "Inventory of extracted json['key'] names only; not diffed against live backend response payloads.",
        "flutter_mock_hints": fl_data["mock_hints_total"],
        "backend_role_tokens": len(be_data["role_tokens"]),
        "flutter_role_tokens": len(fl_data["role_tokens"]),
        "skipped_oversized_files": be_data["skipped_oversized_files"] + fl_data["skipped_oversized_files"],
    }
    report["diff"] = {
        "verb_mismatches": diff["verb_mismatches"][:150],
        "flutter_only": diff["flutter_only"][:200],
        "backend_only": diff["backend_only"][:300],
        "matched_sample": diff["matched"][:200],
    }
    report["rbac"] = {
        "backend_tokens": be_data["role_tokens"],
        "flutter_tokens": fl_data["role_tokens"],
    }
    report["flutter_mock_hints"] = fl_data["mock_hints"]
    report["flutter_fromjson_keys"] = fl_data["fromjson_keys"]

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = repo / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    print(f"[drift-sync] scanned: {repo}")
    print(f"  backend={report['backend_root']} flutter={report['flutter_root']}")
    print(f"  matched={s['matched']} verb_mismatch={s['verb_mismatches']} flutter_only={s['flutter_only']} backend_only={s['backend_only']}")
    print(f"  fromjson_keys={s['flutter_fromjson_keys']} mock_hints={s['flutter_mock_hints']}")
    print(f"  wrote: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
