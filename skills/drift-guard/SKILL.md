---
name: drift-guard
description: Expert AI engineering laws, anti-hallucination boundaries, zero-placeholder rules, minimal-diff discipline, root-cause debugging, and verification-before-claim gate for writing, fixing, or refactoring code in any repository. Runs a lightweight pre-flight/post-edit drift gate script first. Make sure to use this skill whenever building features, fixing bugs, debugging failures, refactoring code, reviewing AI-generated ("vibe coded") changes, or preparing any change to ship — even if the user does not explicitly mention "drift-guard" or "audit".
---

# drift-guard — Expert Engineering Laws & Zero-Drift Build Gate

Read `references/ai-engineering-laws.md` and `references/evidence-contract.md` when available. Every code change obeys these hard boundaries: no hallucinated APIs, no fake/placeholder data, no silent fallbacks, no cross-boundary mismatches, no secret leaks, no dead code, and no unverified "done" claims.

## Mandatory Build / Fix / Debug Loop

> **Trivial-Edit Fast Path:** For single-line typo, doc, or formatting edits that touch no logic/data/auth boundaries, skip the 8-line plan and full ledger—just verify the changed line and run any relevant check.

### 1. Ground Truth First (Anti-Hallucination)
- Before writing or calling any symbol, route, table column, env var, or package API, verify it exists in the actual repo (`manifest` + narrow source slice).
- Read only the relevant 20–60 lines around each target site. Never dump whole directories into context.

### 2. Brief Pre-Edit Plan (Max 8 Lines)
State before editing:
- Exact files to modify (and why each file is required).
- The contract/boundary being preserved or fixed (DB <-> API <-> UI <-> Caller).
- The exact verification command you will run afterward.

### 3. Minimal Root-Cause Edit (Zero Bloat & Zero Fake Code)
- Fix the single upstream source of truth; do not scatter symptom patches across callers.
- Never introduce `lorem ipsum`, dummy lists, `Future.delayed` fake loading, `TODO: implement`, empty stubs, silent `catch {}`, or hardcoded currency/brand/tenant/secret values.
- Never mask missing backend keys with silent defaults (`json['x'] ?? 0`) unless documented as intentional.
- Delete any unused imports, dead variables, commented-out code, or single-use wrappers you create or render obsolete.
- Scope every backend read/write by authenticated user/tenant ownership and explicitly allowlist validated input fields.

### 4. Post-Edit Deterministic Drift Gate
Run the lightweight gate on the repo (or narrow subpath/changed files) after editing:
```bash
python scripts/preflight_guard.py <repo-root> --out _audit/guard-index.json
```
Pass `--changed` (inside a git repo) to scan only modified/untracked files with minimal token output:
```bash
python scripts/preflight_guard.py <repo-root> --changed --out _audit/guard-index.json
```
Exit code `2` means `gate=BLOCKED` (`CRITICAL`/`HIGH` hit); pass `--no-fail` only for audit-only runs. Remember: `gate=PASS` only means **no regex rule matched** — it does not prove absence of logic bugs, IDOR, or runtime errors. Triage every hit and redact any secret previews (`ab12...<REDACTED>`). Use inline `driftkit:ignore` only with a concrete reason.

### 5. Verification-Before-Claim Gate
- Run the real test, linter, typecheck, or build command for the edited stack.
- Read the actual exit code and output.
- Report using this compact format:
```text
Changes: <file:line — one-line root-cause summary>
Guard: <command -> clean | N findings resolved | N remaining with reason>
Verify: <exact test/build command -> exit code & summary>
Blind spots: <untested runtime paths, external APIs, or NOT_CHECKED items>
```
Never claim "zero bugs", "100% secure", or "fixed" without observed command output. If execution is blocked, mark `FIXED_PENDING_VERIFY`.
