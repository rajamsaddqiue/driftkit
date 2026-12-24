---
name: drift-core
description: Audit core features, modules, plugins, and addons in any codebase for broken wiring, payload/schema drift, duplicate routes, dead hooks, and missing contracts. Runs a zero-dependency Python indexer first to save tokens and eliminate hallucinations. Use when asked to audit core wiring, find gaps between modules/addons, verify contracts, or check architecture drift before releasing.
---

# drift-core — Core, Module & Addon Wiring Audit

Follow the shared evidence contract (`references/evidence-contract.md`) and engineering laws (`references/ai-engineering-laws.md`): never mark anything `PASS`, `CLEAN`, or `FIXED` without direct `path:line` evidence or observed command output. Zero hardcoded framework names, paths, or module names—discover everything dynamically.

## Rules
- **Run the scanner script first.** Do not read whole source trees into context.
- **Work one phase/module at a time.** Persist state to `_audit/core-ledger.json`.
- **Read narrow slices only** (20–60 lines around flagged hits).
- **Audit first, fix later.** Do not edit app code unless asked to enter the fix phase.

## Workflow

### Phase 0 — Docs & Repo Fingerprint
1. Run:
   ```bash
   python scripts/discover_core.py <repo-root> --out _audit/core-index.json
   ```
   (From this skill's folder; on Windows/macOS/Linux `python` or `python3`.)
2. Read `_audit/core-index.json` summary, `stacks`, `docs`, and `modules`.
3. Read only the relevant project docs listed in `docs` (`README*`, `AGENTS*`, `ARCHITECTURE*`, etc.).
4. Emit a compact Repo Profile (max 25 lines) and list the exact modules/addons to inspect.

### Phase 1 — Triage Index Signals
Inspect these sections of `_audit/core-index.json` without scanning raw directories:
- `duplicate_routes`: conflicting verb+path registrations
- `orphan_event_candidates`: dispatched events without visible listener registration
- `modules`: verify each module/addon manifest, loader registration, migrations, and feature flags

### Phase 2 — Module-by-Module Contract Verification
For each module/addon batch, verify exact `path:line` on BOTH sides of each boundary:
1. **Route <-> Handler**: target class/method exists, HTTP verb matches, middleware applied, route params match signature.
2. **Caller <-> Callee**: argument count, types, return shape, null handling.
3. **Request <-> Handler <-> DB**: validated keys, mass-assignment/fillable keys, migration/table columns, JSON keys, enum values. Flag `snake_case`/`camelCase` drift and silently dropped fields.
4. **Addon <-> Core**: module registered in loader, config keys have safe fallbacks, disabling/uninstalling does not break core.
5. **Async & Side Effects**: event listeners exist, job payload matches consumer, cache invalidated on write, webhooks resolve context safely.
6. **Dead / Orphaned Wiring**: UI actions without backend targets, backend handlers with no caller.

### Phase 3 — Verify & Report
Re-read both sides of every candidate issue before writing it. Drop anything unverified or mark it `PROBABLE` / `NOT_CHECKED`.

Use this finding format:
```text
[DC-001] <SEVERITY: CRITICAL|HIGH|MEDIUM|LOW> | <CONFIRMED|PROBABLE|NOT_CHECKED>
Boundary: <module or layer pair>
Evidence A: <path:line> — <exact symbol/key/route>
Evidence B: <path:line or MISSING (search pattern used)>
Impact: <one concrete sentence>
Fix: <minimal root-cause edit target>
Verify: <exact command or test>
```

End with a Coverage Ledger:
- Total modules/routes/events indexed
- Modules checked vs not checked
- Counts by severity & status
- Explicit blind spots (runtime routes, dynamic reflection, external webhooks)
