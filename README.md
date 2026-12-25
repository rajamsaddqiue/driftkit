# driftkit

Low-token, evidence-gated AI agent skills for building and auditing **any codebase** across five layers:

| Skill | Focus | Deterministic Scanner |
| :--- | :--- | :--- |
| **`drift-guard`** | Expert AI engineering laws, anti-hallucination boundaries, zero-placeholder/stub gate, minimal diffs, root-cause debugging, verification-before-claim | `skills/drift-guard/scripts/preflight_guard.py` |
| **`drift-core`** | Core features, modules, plugins & addons wiring, duplicate routes, orphan events, stubs, empty catches, schema/payload drift | `skills/drift-core/scripts/discover_core.py` |
| **`drift-sync`** | Backend ↔ Flutter API route parity, verb mismatches, payload/model keys, live vs mock data, RBAC parity | `skills/drift-sync/scripts/diff_backend_flutter.py` |
| **`drift-sec`** | Backend ↔ Flutter security, multi-tenant/IDOR bypasses, mass assignment, secret-redacted leak scan, OWASP mobile/web risks | `skills/drift-sec/scripts/scan_security.py` |
| **`drift-ux`** | Backend ↔ Flutter UI/UX hardcodes, theme-token drift, placeholders, silent catches, missing Loading/Empty/Error states | `skills/drift-ux/scripts/scan_ui.py` |

## Why It Uses Less Tokens & Avoids Hallucinations

1. **Scripts scan; LLMs reason.** Each skill ships a standalone, zero-dependency Python 3 scanner that writes a compact JSON index to `_audit/`. The agent reads the index instead of dumping entire source trees into context.
2. **Evidence Contract (`shared/evidence-contract.md`).** Every finding requires exact `path:line` evidence on both sides (or `MISSING` plus the search query), a strict status (`CONFIRMED` | `PROBABLE` | `RUNTIME_CHECK_NEEDED` | `NOT_CHECKED`), and a concrete verification command.
3. **AI Engineering Laws (`shared/ai-engineering-laws.md`).** Nine hard rules preventing common AI coding mistakes: hallucinated APIs, fake/placeholder code, silent fallbacks, cross-boundary drift, over-engineering, symptom patching, tenant/security bypasses, missing UI states, and token waste.
4. **Zero hardcoded stacks or paths.** Phase 0 reads repo manifests (`composer.json`, `package.json`, `pubspec.yaml`, `pyproject.toml`, `go.mod`, `Cargo.toml`) and project docs dynamically.
5. **Secret redaction built in.** `drift-sec` and `drift-guard` mask API keys, JWTs, DB DSNs, and private key headers before writing JSON so live credentials do not enter LLM context.

## Quick Install

Requires Python 3.9+ (stdlib only, no `pip install`).

```bash
# Install into the current repo's .agents/skills/
python install.py --target .agents/skills

# Or install globally for your agent tool
python install.py --target ~/.gemini/config/skills
python install.py --target ~/.claude/skills
```

Use `--force` to overwrite previously installed skill folders (re-run `install.py --force` after updating this repo, since `shared/*.md` files are copied into each skill's `references/` directory).

## Standalone CLI Usage (Works Even Without an AI Agent)

```bash
python skills/drift-guard/scripts/preflight_guard.py /path/to/repo --changed --out _audit/guard-index.json
python skills/drift-core/scripts/discover_core.py /path/to/repo --out _audit/core-index.json
python skills/drift-sync/scripts/diff_backend_flutter.py /path/to/repo --out _audit/sync-index.json
python skills/drift-sec/scripts/scan_security.py /path/to/repo --out _audit/sec-index.json
python skills/drift-ux/scripts/scan_ui.py /path/to/repo --out _audit/ux-index.json
```

Recommended audit order: `drift-core` -> `drift-sync` -> `drift-sec` -> `drift-ux`.
Use `drift-guard` before and after every build/fix/refactor pass.

See [PROMPTS.md](PROMPTS.md) for copy-paste prompts covering every skill, strict-mode prefix, pre-release audit, fix-one-ID loop, and low-token session resume.

Always add `_audit/` to your target repository's `.gitignore` before committing.

## Known Limits (Be Honest)

- **`drift-guard` exit codes & pre-commit hook**: `preflight_guard.py` exits `2` when `gate=BLOCKED` (`CRITICAL`/`HIGH` findings or oversized skipped files); pass `--no-fail` for audit-only runs. It combines **stdlib Python AST checks** (`ast.parse` for silent `except`, `os.system`/`os.popen`, and `subprocess` `shell=`) with regex triage, detects locally installed real analyzers (`recommended_analyzers`: `ruff`, `mypy`, `tsc`, `eslint`, `phpstan`, `flutter`, `semgrep`, `gitleaks`), and executes them into unified JSON when `--run-analyzers` is passed. For enforcement outside LLM context, copy `shared/hooks/pre-commit.sh` into `.git/hooks/pre-commit`.
- **`drift-sync` scope**: Auto-detects **REST Backend ↔ Flutter** (`pubspec.yaml`) and **Web/RN clients** (`package.json` with React, Next.js, Vue, Svelte, Angular, or React Native; use `--client <dir>` if needed). GraphQL, tRPC, and native Swift/Kotlin clients are not auto-detected yet.
- **Static limits**: Scanners track `skipped_oversized_files` (>512 KB), `skipped_gitignored_env`, and truncation counts in JSON `summary`. Static triage still cannot prove runtime authorization/IDOR or concurrency safety without real integration tests.
- **Inline ignore**: Append `driftkit:ignore` on a line to suppress non-secret code hits in `drift-guard` (never suppresses secret/private-key rules).

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## Layout

```text
driftkit/
├── install.py
├── PROMPTS.md
├── shared/
│   ├── ai-engineering-laws.md
│   ├── evidence-contract.md
│   └── hooks/pre-commit.sh
├── skills/
│   ├── drift-guard/  (SKILL.md + scripts/preflight_guard.py)
│   ├── drift-core/   (SKILL.md + scripts/discover_core.py)
│   ├── drift-sync/   (SKILL.md + scripts/diff_backend_flutter.py)
│   ├── drift-sec/    (SKILL.md + scripts/scan_security.py)
│   └── drift-ux/     (SKILL.md + scripts/scan_ui.py)
└── tests/
    └── test_scripts.py
```

## License

MIT — see [LICENSE](LICENSE).
