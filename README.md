# driftkit

[![CI](https://github.com/rajamsaddqiue/driftkit/actions/workflows/ci.yml/badge.svg)](https://github.com/rajamsaddqiue/driftkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Lightweight, zero-dependency AI agent skills paired with static triage scanners for building and auditing codebases across five layers.

> **Note:** This repository is unrelated to the Java `driftkit-ai/driftkit-framework` project. It is an early-stage static triage toolkit (`v0.3.0`) — see [Known Limits & Boundaries](#known-limits--boundaries) for what it does and does not prove.

| Skill | Focus | Deterministic Scanner |
| :--- | :--- | :--- |
| **`drift-guard`** | Expert AI engineering laws, anti-hallucination boundaries, zero-placeholder/stub gate, minimal diffs, root-cause debugging, verification-before-claim | `skills/drift-guard/scripts/preflight_guard.py` |
| **`drift-core`** | Core features, modules, plugins & addons wiring, duplicate routes, orphan events, stubs, empty catches, schema/payload drift | `skills/drift-core/scripts/discover_core.py` |
| **`drift-sync`** | Backend ↔ Flutter API route parity, verb mismatches, payload/model keys, live vs mock data, RBAC parity | `skills/drift-sync/scripts/diff_backend_flutter.py` |
| **`drift-sec`** | Backend ↔ Flutter security, multi-tenant/IDOR bypasses, mass assignment, secret-redacted leak scan, OWASP mobile/web risks | `skills/drift-sec/scripts/scan_security.py` |
| **`drift-ux`** | Backend ↔ Flutter UI/UX hardcodes, theme-token drift, placeholders, silent catches, missing Loading/Empty/Error states | `skills/drift-ux/scripts/scan_ui.py` |

## What Static Triage Gives You (and What It Doesn't)

1. **Scripts triage; LLMs reason.** Each skill ships a standalone, zero-dependency Python 3 scanner that writes a compact JSON index to `_audit/` so an agent can inspect targeted leads instead of dumping whole source trees into context. Token savings only happen when the agent actually reads the `_audit/` summary instead of re-reading full files.
2. **Evidence Contract (`shared/evidence-contract.md`).** Every finding requires exact `path:line` evidence on both sides (or `MISSING` plus the search query), a strict status (`CONFIRMED` | `PROBABLE` | `RUNTIME_CHECK_NEEDED` | `NOT_CHECKED`), and a concrete verification command.
3. **AI Engineering Laws (`shared/ai-engineering-laws.md`).** Nine hard rules guiding agents away from common coding mistakes: hallucinated APIs, fake/placeholder code, silent fallbacks, cross-boundary drift, over-engineering, symptom patching, tenant/security bypasses, missing UI states, and token waste.
4. **Manifest-driven discovery.** Phase 0 inspects repo manifests (`composer.json`, `package.json`, `pubspec.yaml`, `pyproject.toml`, `go.mod`, `Cargo.toml`) and project docs instead of assuming hardcoded paths.
5. **Secret redaction before output.** `drift-sec` and `drift-guard` mask recognized API keys, JWTs, DB DSNs, and private key headers before writing JSON to reduce the risk of live credentials entering LLM context. Redaction is pattern-based — always treat secret scanning with `gitleaks` as authoritative.

See a real, unmodified scanner summary (run against this repo) in [examples/sample-guard-index.json](examples/sample-guard-index.json).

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

Run all five scanners at once with the unified runner (zero dependencies):

```bash
python driftkit.py init /path/to/repo --install-hook
python driftkit.py /path/to/repo --no-fail --sarif
python driftkit.py /path/to/repo --only guard --base origin/main --sarif
```

Or use the reusable GitHub Action in any repo:

```yaml
- uses: rajamsaddqiue/driftkit@v0.3.0
  with:
    base: origin/main
    sarif: "true"
```

Or run any single scanner directly:

```bash
python skills/drift-guard/scripts/preflight_guard.py /path/to/repo --changed --out _audit/guard-index.json
python skills/drift-guard/scripts/preflight_guard.py /path/to/repo --save-baseline .driftkit-baseline.json
python skills/drift-guard/scripts/preflight_guard.py /path/to/repo --baseline .driftkit-baseline.json --sarif-out _audit/guard.sarif
python skills/drift-core/scripts/discover_core.py /path/to/repo --out _audit/core-index.json
python skills/drift-sync/scripts/diff_backend_flutter.py /path/to/repo --out _audit/sync-index.json
python skills/drift-sec/scripts/scan_security.py /path/to/repo --out _audit/sec-index.json
python skills/drift-ux/scripts/scan_ui.py /path/to/repo --out _audit/ux-index.json
```

Optional `.driftkit.json` at your repo root configures `drift-guard` defaults:

```json
{
  "exclude": ["legacy_vendor"],
  "fail_on": ["CRITICAL", "HIGH"],
  "baseline": ".driftkit-baseline.json"
}
```

See [BENCHMARKS.md](BENCHMARKS.md) for measured runtime and output-size numbers.

Recommended audit order: `drift-core` -> `drift-sync` -> `drift-sec` -> `drift-ux`.
Use `drift-guard` before and after every build/fix/refactor pass.

See [PROMPTS.md](PROMPTS.md) for copy-paste prompts covering every skill, strict-mode prefix, pre-release audit, fix-one-ID loop, and low-token session resume.

Always add `_audit/` to your target repository's `.gitignore` before committing.

## Safe Trial Checklist

1. **Read before installing:** Review `install.py`, `shared/hooks/pre-commit.sh`, and the five `*.py` scanners before running them or installing a git hook.
2. **Isolate outputs:** Add `_audit/` to your target repository's `.gitignore` and run on a branch with `--no-fail` first.
3. **Verify leads:** Treat `CONFIRMED`/`PROBABLE` hits as static triage leads to cross-check with tests and dedicated tools (`gitleaks`, `semgrep`, `ruff`, `mypy`, `tsc`, `eslint`, `phpstan`, `flutter analyze`).

## Known Limits & Boundaries

| Area | Supported Today | Not Guaranteed / Not Yet Supported |
| :--- | :--- | :--- |
| **`drift-sync` clients** | REST backend ↔ Flutter (`pubspec.yaml`), React / Next.js / Vue / Svelte / Angular / React Native (`package.json`), basic Kotlin Retrofit / Swift `URL(string: ".../api/...")`, OpenAPI/Swagger JSON diffs, GraphQL `type Query`/`Mutation` vs. `*.graphql` client ops, starter gRPC `.proto` inventory, and starter tRPC procedure diff (`--client <dir>` optional) | Dynamic GraphQL/tRPC codegen and complex runtime middleware can still hide routes |
| **`drift-sec` security** | Static regex/AST triage with pattern-based redaction, `--baseline`/`--save-baseline`, and `--format sarif` / `--sarif-out` | Does **not** prove the absence of IDOR, authz bypasses, logic flaws, or race conditions; pair with `gitleaks`, `semgrep`, and integration tests |
| **`drift-guard` gate** | Exits `2` when `gate=BLOCKED`; `--no-fail`, `--changed`, `--staged`, `--base <ref>` PR diff mode, `--baseline`/`--save-baseline`, `--format sarif` / `--sarif-out`, `.driftkit.json` config, Python `ast.parse` checks, and opt-in `--run-analyzers` | External analyzer hooks only run tools already installed locally; copy `shared/hooks/pre-commit.sh` into `.git/hooks/pre-commit` to enforce outside LLM context |
| **File limits** | Tracks `skipped_oversized_files` (>512 KB), `skipped_gitignored_env`, and truncation counts in JSON `summary` | Files >512 KB and runtime-only code paths are not deeply analyzed |
| **Inline ignore** | Append `driftkit:ignore` on a line to suppress non-secret code hits in `drift-guard` | Never suppresses secret/private-key rules |

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## Layout

```text
driftkit/
├── .github/workflows/ci.yml
├── CHANGELOG.md
├── examples/
│   └── sample-guard-index.json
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

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT — see [LICENSE](LICENSE).
