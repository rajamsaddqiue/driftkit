#!/usr/bin/env python3
"""Deterministic, zero-dependency repo fingerprinter and core wiring indexer."""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "build",
    "dist",
    "out",
    ".dart_tool",
    ".gradle",
    ".idea",
    ".vscode",
    "__pycache__",
    ".venv",
    "venv",
    "storage",
    "cache",
    "coverage",
    ".next",
    ".nuxt",
    "Pods",
    "_audit",
    "tests",
    "test",
    "spec",
    "__tests__",
    "fixtures",
}

MANIFEST_FILES = {
    "composer.json": "php",
    "package.json": "node",
    "pubspec.yaml": "flutter_or_dart",
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java",
    "Gemfile": "ruby",
}

DOC_PATTERNS = re.compile(
    r"^(readme|agents|claude|architecture|security|design|api|url_map|blueprint|contributing|changelog).*\.(md|txt)$",
    re.IGNORECASE,
)

MODULE_DIR_NAMES = {
    "modules",
    "addons",
    "plugins",
    "packages",
    "extensions",
    "features",
    "apps",
    "services",
}

ROUTE_PATTERNS = [
    # Laravel PHP: Route::get('/path', ...)
    re.compile(
        r"Route::(?P<verb>get|post|put|patch|delete|options|any|match|resource|apiResource)\s*\(\s*['\"](?P<path>[^'\"]+)['\"]",
        re.IGNORECASE,
    ),
    # Express / Fastify / Hono: app.get('/path', ...) or router.post('/path', ...)
    re.compile(
        r"\b(?:app|router|server)\.(?P<verb>get|post|put|patch|delete|all)\s*\(\s*['\"](?P<path>/[^'\"]*)['\"]",
        re.IGNORECASE,
    ),
    # FastAPI / Flask: @app.get("/path") / @router.post("/path") / @bp.route("/path")
    re.compile(
        r"@(?:app|router|bp|blueprint)\.(?P<verb>get|post|put|patch|delete|route)\s*\(\s*['\"](?P<path>/[^'\"]*)['\"]",
        re.IGNORECASE,
    ),
    # NestJS: @Get('path')
    re.compile(
        r"@(?P<verb>Get|Post|Put|Patch|Delete)\s*\(\s*['\"](?P<path>[^'\"]*)['\"]\s*\)"
    ),
    # Go Gin / Echo / Fiber / Chi
    re.compile(
        r"\.\s*(?P<verb>GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*['\"](?P<path>/[^'\"]*)['\"]"
    ),
]

LARAVEL_PREFIX_RE = re.compile(r"Route::prefix\s*\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
FASTAPI_ROUTER_PREFIX_RE = re.compile(r"\bAPIRouter\s*\([^)]*\bprefix\s*=\s*['\"]([^'\"]+)['\"]")
BLOCK_COMMENT_RE = re.compile(r"/\*[^*]*(?:\*(?!/)[^*]*)*\*/")

EVENT_DISPATCH_PATTERNS = [
    re.compile(r"\bevent\s*\(\s*new\s+([A-Z][A-Za-z0-9_]+)"),
    re.compile(r"\b([A-Z][A-Za-z0-9_]+)::dispatch\s*\("),
    re.compile(r"\bemit\s*\(\s*['\"]([a-zA-Z0-9_.:-]+)['\"]"),
]

EVENT_LISTENER_PATTERNS = [
    re.compile(r"([A-Z][A-Za-z0-9_]+)::class\s*=>"),
    re.compile(r"Event::listen\s*\(\s*([A-Z][A-Za-z0-9_]+)::class"),
    re.compile(r"function\s+handle\s*\(\s*([A-Z][A-Za-z0-9_]+)\s+\$"),
    re.compile(r"\bon\s*\(\s*['\"]([a-zA-Z0-9_.:-]+)['\"]"),
]

STUB_HINT_RE = re.compile(r"(?:NotImplementedError|UnimplementedError|TODO\s*:\s*implement|FIXME\s*:\s*implement|throw\s+new\s+(?:Error|Exception)\s*\(\s*['\"]not implemented)", re.IGNORECASE)

_CATCH_COMMENT = r"(?://[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*\*/)"
EMPTY_CATCH_RE = re.compile(
    rf"\b(?:catch\s*(?:\([^)]*\))?|on\s+[A-Z][A-Za-z0-9_<>]*)\s*\{{\s*(?:{_CATCH_COMMENT}\s*)*\}}|\bexcept\b[^\n:]*:\s*(?:#[^\n]*)?\n[ \t]*(?:pass\b|\.{3})|\bexcept\b[^\n:]*:[ \t]*(?:pass\b|\.{3})"
)


def _brace_delta(line: str, in_block_comment: bool = False) -> tuple[int, bool]:
    """Count net { / } outside quotes, // comments, and /* ... */ comments."""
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

MODEL_PATTERNS = [
    re.compile(r"class\s+([A-Z][A-Za-z0-9_]+)\s+extends\s+(?:Model|Authenticatable|Pivot)\b"),
    re.compile(r"class\s+([A-Z][A-Za-z0-9_]+)\s*\([^)]*(?:BaseModel|models\.Model|Base)\b"),
    re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?([a-zA-Z0-9_]+)[`\"']?", re.IGNORECASE),
    re.compile(r"Schema::create\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]"),
]

SOURCE_EXTS = {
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
    ".rs",
    ".dart",
    ".json",
    ".yaml",
    ".yml",
}


def walk_repo(root: Path, max_depth: int = 12, excludes: set[str] | None = None):
    skip = SKIP_DIRS.union(excludes or set())
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = len(current.parts) - root_depth
        if depth >= max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d not in skip and not d.endswith(".egg-info")
        ]
        yield current, dirnames, sorted(filenames)


MAX_FILE_BYTES = 512_000


def read_text_safe(path: Path, max_bytes: int = MAX_FILE_BYTES) -> tuple[str, bool]:
    try:
        if path.stat().st_size > max_bytes:
            return "", True
        return path.read_text(encoding="utf-8", errors="ignore"), False
    except OSError:
        return "", False


def rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def normalize_path(raw: str) -> str:
    p = raw.strip()
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"/+", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    p = re.sub(r"\{[^}]+\}", "{param}", p)
    p = re.sub(r"<[^>]+>", "{param}", p)
    p = re.sub(r":[a-zA-Z_][a-zA-Z0-9_]*", "{param}", p)
    return p.lower()


def scan_repo(root: Path, excludes: set[str] | None = None) -> dict[str, Any]:
    stacks: list[dict[str, str]] = []
    docs: list[str] = []
    modules: list[dict[str, str]] = []
    routes: list[dict[str, Any]] = []
    models: list[dict[str, str]] = []
    dispatches: list[dict[str, Any]] = []
    listeners: set[str] = set()
    stubs: list[dict[str, Any]] = []
    empty_catches: list[dict[str, Any]] = []
    stubs_total = 0
    empty_catches_total = 0
    file_counts: Counter[str] = Counter()
    module_seen: set[str] = set()
    skipped_oversized = 0

    for current, dirnames, filenames in walk_repo(root, excludes=excludes):
        depth = 0 if current == root else len(current.relative_to(root).parts)

        # Detect module/addon roots (within first 3 levels)
        if depth <= 3 and current.name.lower() in MODULE_DIR_NAMES:
            for d in dirnames:
                mod_path = rel(current / d, root)
                if mod_path not in module_seen:
                    module_seen.add(mod_path)
                    modules.append({"name": d, "path": mod_path, "container": current.name})

        for fname in filenames:
            fpath = current / fname
            f_rel = rel(fpath, root)
            ext = fpath.suffix.lower()
            if ext:
                file_counts[ext] += 1

            if fname in MANIFEST_FILES and depth <= 2:
                stacks.append({
                    "manifest": f_rel,
                    "ecosystem": MANIFEST_FILES[fname],
                })

            if DOC_PATTERNS.match(fname) and depth <= 3:
                docs.append(f_rel)

            if ext not in SOURCE_EXTS:
                continue
            if fname.endswith((".g.dart", ".freezed.dart", ".min.js", ".lock")):
                continue

            text, was_oversized = read_text_safe(fpath)
            if was_oversized:
                skipped_oversized += 1
                continue
            if not text:
                continue
            lines = text.splitlines()

            is_route_file = (
                "route" in f_rel.lower()
                or "controller" in f_rel.lower()
                or ext in {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java", ".kt", ".rs"}
            )
            if is_route_file:
                prefix_stack: list[tuple[str, int]] = []
                brace_depth = 0
                in_block_comment = False
                fastapi_prefix = ""
                if ext == ".py":
                    fm = FASTAPI_ROUTER_PREFIX_RE.search(text)
                    if fm:
                        fastapi_prefix = fm.group(1).strip("/")
                for i, line in enumerate(lines, start=1):
                    stripped = line.strip()
                    is_comment = stripped.startswith(("//", "#", "/*", "*")) or in_block_comment
                    if not is_comment and "re.compile(" not in line:
                        pm = LARAVEL_PREFIX_RE.search(line)
                        if pm:
                            prefix_stack.append((pm.group(1).strip("/"), brace_depth))
                        active_prefix = "/".join(p for p, _ in prefix_stack if p)
                        if not active_prefix and fastapi_prefix and "@router." in line:
                            active_prefix = fastapi_prefix
                        for pat in ROUTE_PATTERNS:
                            matched_any = False
                            for m in pat.finditer(line):
                                verb = m.group("verb").upper()
                                raw_path = m.group("path")
                                if raw_path.startswith(("http://", "https://")):
                                    continue
                                combined = (
                                    f"/{active_prefix}/{raw_path.lstrip('/')}"
                                    if active_prefix and not raw_path.startswith(("/" + active_prefix,))
                                    else raw_path
                                )
                                routes.append({
                                    "verb": verb,
                                    "path": raw_path,
                                    "norm_path": normalize_path(combined),
                                    "file": f_rel,
                                    "line": i,
                                    "snippet": stripped[:140],
                                })
                                matched_any = True
                            if matched_any:
                                break
                    delta, in_block_comment = _brace_delta(line, in_block_comment)
                    brace_depth += delta
                    while prefix_stack and brace_depth <= prefix_stack[-1][1]:
                        prefix_stack.pop()

            for i, line in enumerate(lines, start=1):
                if "re.compile(" in line:
                    continue
                stripped = line.strip()
                if stripped.startswith(("//", "#", "/*", "*")):
                    if not STUB_HINT_RE.search(line):
                        continue
                else:
                    for pat in MODEL_PATTERNS:
                        m = pat.search(line)
                        if m:
                            models.append({
                                "name": m.group(1),
                                "file": f_rel,
                                "line": i,
                            })
                    for pat in EVENT_DISPATCH_PATTERNS:
                        m = pat.search(line)
                        if m:
                            sym = m.group(1)
                            if sym.endswith("Job"):
                                continue
                            dispatches.append({
                                "symbol": sym,
                                "file": f_rel,
                                "line": i,
                            })
                    for pat in EVENT_LISTENER_PATTERNS:
                        m = pat.search(line)
                        if m and m.groups():
                            listeners.add(m.group(1))
                if STUB_HINT_RE.search(line):
                    stubs_total += 1
                    if len(stubs) < 100:
                        stubs.append({
                            "file": f_rel,
                            "line": i,
                            "snippet": stripped[:140],
                        })

            # Multi-line empty catch block detection (strip /* ... */ block comments while preserving line numbers)
            catch_scan_text = text if ext == ".py" else BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
            for m in EMPTY_CATCH_RE.finditer(catch_scan_text):
                line_no = catch_scan_text.count("\n", 0, m.start()) + 1
                line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                if "re.compile(" in line_text:
                    continue
                empty_catches_total += 1
                if len(empty_catches) < 100:
                    empty_catches.append({
                        "file": f_rel,
                        "line": line_no,
                        "snippet": m.group(0).replace("\n", " ").strip()[:140],
                    })

    # Detect duplicate verb+path definitions
    route_buckets: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in routes:
        route_buckets[(r["verb"], r["norm_path"])].append(r)

    duplicate_routes = [
        {"verb": verb, "norm_path": npath, "count": len(items), "locations": [f"{x['file']}:{x['line']}" for x in items[:6]]}
        for (verb, npath), items in sorted(route_buckets.items())
        if len(items) > 1
    ]

    # Dispatched events without obvious listener registration
    orphan_events = []
    seen_orphan: set[tuple[str, str]] = set()
    for d in dispatches:
        sym = d["symbol"]
        if sym not in listeners and (sym, d["file"]) not in seen_orphan:
            seen_orphan.add((sym, d["file"]))
            orphan_events.append(d)

    return {
        "schema": "driftkit.core.v1",
        "repo_root": str(root.resolve()),
        "summary": {
            "manifests": len(stacks),
            "docs": len(docs),
            "modules_or_addons": len(modules),
            "routes_total": len(routes),
            "unique_route_signatures": len(route_buckets),
            "duplicate_route_signatures": len(duplicate_routes),
            "models_or_tables": len(models),
            "event_dispatches": len(dispatches),
            "orphan_event_candidates": len(orphan_events),
            "stub_or_unimplemented_hints": stubs_total,
            "empty_catch_blocks": empty_catches_total,
            "skipped_oversized_files": skipped_oversized,
            "truncated": {
                "routes": max(0, len(routes) - 1500),
                "models": max(0, len(models) - 500),
                "duplicate_routes": max(0, len(duplicate_routes) - 100),
                "orphan_event_candidates": max(0, len(orphan_events) - 100),
                "stubs": max(0, stubs_total - 100),
                "empty_catches": max(0, empty_catches_total - 100),
            },
        },
        "stacks": stacks,
        "docs": docs[:50],
        "top_extensions": file_counts.most_common(12),
        "modules": modules[:100],
        "duplicate_routes": duplicate_routes[:100],
        "orphan_event_candidates": orphan_events[:100],
        "stub_or_unimplemented_hints": stubs,
        "empty_catch_blocks": empty_catches,
        "routes": routes[:1500],
        "models": models[:500],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build compact core/module/addon index for drift-core.")
    parser.add_argument("repo", nargs="?", default=".", help="Path to target repository")
    parser.add_argument("--exclude", action="append", default=[], help="Directory name to exclude (repeatable)")
    parser.add_argument("--out", default="_audit/core-index.json", help="Output JSON path (relative to repo or absolute)")
    args = parser.parse_args()

    root = Path(args.repo).resolve()
    if not root.is_dir():
        raise SystemExit(f"Repository path not found: {root}")

    report = scan_repo(root, excludes=set(args.exclude))
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = root / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s = report["summary"]
    print(f"[drift-core] indexed: {root}")
    print(f"  manifests={s['manifests']} docs={s['docs']} modules={s['modules_or_addons']}")
    print(f"  routes={s['routes_total']} unique={s['unique_route_signatures']} dupes={s['duplicate_route_signatures']}")
    print(f"  models={s['models_or_tables']} dispatches={s['event_dispatches']} orphan_event_candidates={s['orphan_event_candidates']}")
    print(f"  stubs={s['stub_or_unimplemented_hints']} empty_catches={s['empty_catch_blocks']}")
    print(f"  wrote: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
