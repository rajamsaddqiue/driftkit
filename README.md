# driftkit

Low-token, evidence-gated AI agent skills for auditing **any codebase** across four layers:

| Skill | Focus | Deterministic Scanner |
| :--- | :--- | :--- |
| **`drift-core`** | Core features, modules, plugins & addons wiring, duplicate routes, orphan events, schema/payload drift | `skills/drift-core/scripts/discover_core.py` |
| **`drift-sync`** | Backend ↔ Flutter API route parity, verb mismatches, payload/model keys, live vs mock data, RBAC parity | `skills/drift-sync/scripts/diff_backend_flutter.py` |
| **`drift-sec`** | Backend ↔ Flutter security, multi-tenant/IDOR bypasses, secret-redacted leak scan, OWASP mobile/web risks | `skills/drift-sec/scripts/scan_security.py` |
| **`drift-ux`** | Backend ↔ Flutter UI/UX hardcodes, theme-token drift, placeholders, missing Loading/Empty/Error states | `skills/drift-ux/scripts/scan_ui.py` |

## Why It Uses Less Tokens & Avoids Hallucinations

1. **Scripts scan; LLMs reason.** Each skill ships a standalone, zero-dependency Python 3 scanner that writes a compact JSON index to `_audit/`. The agent reads the index instead of dumping entire source trees into context.
2. **Evidence Contract (`shared/evidence-contract.md`).** Every finding requires exact `path:line` evidence on both sides (or `MISSING` plus the search query), a strict status (`CONFIRMED` | `PROBABLE` | `RUNTIME_CHECK_NEEDED` | `NOT_CHECKED`), and a concrete verification command.
3. **Zero hardcoded stacks or paths.** Phase 0 reads repo manifests (`composer.json`, `package.json`, `pubspec.yaml`, `pyproject.toml`, `go.mod`, `Cargo.toml`) and project docs dynamically.
4. **Secret redaction built in.** `drift-sec` masks API keys and private key headers before writing JSON so live credentials do not enter LLM context.

## Quick Install

Requires Python 3.9+ (stdlib only, no `pip install`).

```bash
# Install into the current repo's .agents/skills/
python install.py --target .agents/skills

# Or install globally for your agent tool
python install.py --target ~/.gemini/config/skills
python install.py --target ~/.claude/skills
```

## Standalone CLI Usage (Works Even Without an AI Agent)

```bash
python skills/drift-core/scripts/discover_core.py /path/to/repo --out _audit/core-index.json
python skills/drift-sync/scripts/diff_backend_flutter.py /path/to/repo --out _audit/sync-index.json
python skills/drift-sec/scripts/scan_security.py /path/to/repo --out _audit/sec-index.json
python skills/drift-ux/scripts/scan_ui.py /path/to/repo --out _audit/ux-index.json
```

Recommended run order: `drift-core` -> `drift-sync` -> `drift-sec` -> `drift-ux`.

Always add `_audit/` to your target repository's `.gitignore` before committing.

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## Layout

```text
driftkit/
├── install.py
├── shared/
│   └── evidence-contract.md
├── skills/
│   ├── drift-core/   (SKILL.md + scripts/discover_core.py)
│   ├── drift-sync/   (SKILL.md + scripts/diff_backend_flutter.py)
│   ├── drift-sec/    (SKILL.md + scripts/scan_security.py)
│   └── drift-ux/     (SKILL.md + scripts/scan_ui.py)
└── tests/
    └── test_scripts.py
```

## License

MIT — see [LICENSE](LICENSE).
