# driftkit Prompt Playbook

Copy-paste prompts for every `driftkit` skill and workflow. Keep prompts short and specific so the agent runs the deterministic scanner first, reads only narrow slices, and follows `shared/evidence-contract.md` + `shared/ai-engineering-laws.md`.

> Replace `<repo>`, `<feature>`, `<file>`, or `<ID>` with your real targets.

---

## Universal Strict-Mode Prefix (Prepend to Any Task)

```text
Follow drift-guard, evidence-contract.md, and ai-engineering-laws.md strictly:
- Verify every path, route, symbol, column, and package API in the actual repo before writing code.
- Zero placeholders, mock/dummy data, hardcoded config/currency/brand values, silent fallbacks, empty catches, or dead code.
- Minimal root-cause diff only. Never touch unrelated files.
- Run the real scanner/test/build command before claiming done, and end with exact command output + blind spots.
```

---

## 1. `drift-guard` — Build, Fix, Debug & Pre-Commit Gate

**Build a new feature without drift**
```text
Use drift-guard to implement <feature> in <repo>.
Read only the relevant manifests and narrow slices on BOTH backend and client first.
Give a max 8-line pre-edit plan, implement with real data and all 4 UI states (Loading/Empty/Error/Populated),
run preflight_guard.py --changed, and verify with real tests/analyzer.
```

**Debug & fix a bug (root cause only)**
```text
Use drift-guard to fix this failure: <paste exact error/stack trace>.
Read the exact failing slice first, trace to the single upstream root cause (no symptom patches or empty catches),
apply the minimal fix, run preflight_guard.py --changed, and re-run the failing test/command to prove it passes.
```

**Review AI-generated / "vibe coded" changes before committing**
```text
Use drift-guard to audit my current git diff in <repo>.
Run: python skills/drift-guard/scripts/preflight_guard.py <repo> --changed --out _audit/guard-index.json
Flag hallucinated APIs, placeholders, hardcoded values, silent catches, dead code, missing auth/tenant scoping, and unverified behavior.
Do NOT edit code yet—report confirmed findings with exact file:line evidence.
```

**Refactor safely without bloat or regressions**
```text
Use drift-guard to refactor <file or module> in <repo> for <goal>.
Do not add new abstractions unless strictly reused, remove dead code/unused imports you touch, preserve all contracts,
run preflight_guard.py --changed, and verify existing tests pass with exact output.
```

---

## 2. `drift-core` — Core, Module & Addon Wiring Audit

**Full core wiring & architecture drift audit**
```text
Use drift-core to audit <repo>.
Run: python skills/drift-core/scripts/discover_core.py <repo> --out _audit/core-index.json
Inspect duplicate routes, orphan event candidates, stub/unimplemented hints, empty catch blocks, and module/addon registration.
Audit only (no edits). Persist progress to _audit/core-ledger.json and end with the Coverage Ledger.
```

**Audit one specific module / plugin / addon**
```text
Use drift-core to verify all contracts for module <module-name> in <repo> using _audit/core-index.json.
Verify Route <-> Handler, Request <-> Validator <-> DB columns, Addon <-> Core loader/fallback, and async event/job payloads with exact path:line on both sides.
```

**Verify wiring after adding or removing a feature**
```text
Use drift-core to check if removing/updating <feature or addon> in <repo> left any duplicate routes, orphan events, broken hooks, dead handlers, or missing migrations.
Report only CONFIRMED/PROBABLE issues with path:line evidence.
```

---

## 3. `drift-sync` — Backend ↔ Flutter Parity & RBAC Audit

**Full Backend ↔ Flutter API parity audit**
```text
Use drift-sync to audit Backend <-> Flutter parity in <repo>.
Run: python skills/drift-sync/scripts/diff_backend_flutter.py <repo> --out _audit/sync-index.json
(Pass --backend <dir> --flutter <dir> if auto-detection misses a monorepo layout.)
Audit verb mismatches, flutter_only ghost calls, relevant backend_only endpoints, request/response payload keys, and RBAC parity.
Audit only (no edits). End with the Coverage Ledger.
```

**Hunt fake, mock, or static data in Flutter**
```text
Use drift-sync on <repo> and inspect flutter_mock_hints in _audit/sync-index.json plus providers/repositories for <feature>.
Separate comment-only hits from real executable mock/dummy lists, Future.delayed fake loaders, or ignored API fields.
Report exact path:line evidence.
```

**Check payload casing & silent `fromJson` defaults**
```text
Use drift-sync on <repo> for feature <feature>.
Compare backend JSON responses against Flutter fromJson models line by line.
Flag snake_case/camelCase drift, nullable/type mismatches, wrong envelope keys (data/meta), and silent defaults like json['key'] ?? 0 hiding missing backend keys.
```

**RBAC, permissions & module-gate parity**
```text
Use drift-sync on <repo> to compare backend route middleware/policies against Flutter role/permission/module gates.
Flag any screen/action Flutter allows that backend rejects (403), hides that backend permits, or key typo/case mismatch.
```

---

## 4. `drift-sec` — Defensive Security & Leak Audit

**Full security & secret-redacted leak audit**
```text
Use drift-sec to run a defensive security audit on <repo>.
Run: python skills/drift-sec/scripts/scan_security.py <repo> --out _audit/sec-index.json
Verify every CRITICAL and HIGH hit in 20–40 lines of surrounding code to kill false positives.
Redact all secret values (ab12...<REDACTED>). Do NOT generate exploits. End with the Coverage Ledger.
```

**Multi-tenant / IDOR & client-side trust audit**
```text
Use drift-sec on <repo> focusing on <feature or module>.
Check direct ID lookups without tenant/org/user scoping, global scope bypasses, fallback queries like first(),
and any endpoint trusting client-supplied price, discount, total, role, tenant_id, user_id, or payment_status.
```

**Webhooks, auth lifecycle & upload hardening**
```text
Use drift-sec on <repo> to inspect auth/login/OTP/webhook/upload routes.
Verify HMAC/signature + replay protection, token revocation/refresh, rate limiting, MIME+extension+size upload checks, and no tokens in URL query strings or logs.
```

**Flutter mobile hardening check**
```text
Use drift-sec on <flutter-dir> in <repo>.
Check SharedPreferences vs secure storage, cleartext HTTP endpoints, TLS bypass callbacks, exported Android components, deep-link validation, WebView JS bridges, and debug logs leaking tokens/PII.
```

---

## 5. `drift-ux` — UI/UX Hardcodes, Theme Drift & State Audit

**Full UI/UX hardcode & theme-token audit**
```text
Use drift-ux to audit UI/UX in <repo>.
Run: python skills/drift-ux/scripts/scan_ui.py <repo> --out _audit/ux-index.json
Read the project's actual theme/token/i18n files first, then triage hardcoded colors, hardcoded currency/brand/URLs, placeholders, TODOs, silent catches, and fake delays.
Audit only (no edits). End with the Coverage Ledger.
```

**Audit Loading / Empty / Error / Populated states**
```text
Use drift-ux on <repo> using top_screens_to_review in _audit/ux-index.json.
Inspect the top <N> worst screens (narrow slices) for missing Loading, Empty (with next action), Error (with retry, no raw stack trace),
form validation/in-flight disable, accessibility labels, and mark layout/overflow risks as RUNTIME_CHECK_NEEDED.
```

**Backend/Web ↔ Flutter display parity**
```text
Use drift-ux on <repo> for <feature>.
Compare currency symbol, decimal precision, billing cycle labels, status badges, image fallbacks, and dynamic branding/CMS values between backend/web and Flutter.
Flag exact path:line mismatches.
```

---

## 6. End-to-End Workflows (Lowest Token Waste)

**Full pre-release audit (all 4 scanners in order)**
```text
Run the full driftkit audit on <repo> in order: drift-core -> drift-sync -> drift-sec -> drift-ux.
1. Execute all 4 Python scanners first into _audit/*.json.
2. Read only summaries and top-severity slices (never dump whole directories).
3. Consolidate CONFIRMED findings into _audit/master-ledger.md grouped by CRITICAL -> HIGH -> MEDIUM -> LOW.
4. Do NOT edit app code yet. End with an honest Coverage Ledger and blind spots.
```

**Fix-one-finding-at-a-time loop (after audit)**
```text
Using _audit/master-ledger.md and drift-guard, fix ONLY finding <ID> in <repo>.
Apply the minimal root-cause edit, run preflight_guard.py --changed, execute the finding's Verify command,
and update <ID> to FIXED_VERIFIED (only if observed pass output) or FIXED_PENDING_VERIFY. Stop after this single ID.
```

**Resume a large audit in a new session (zero token re-reading)**
```text
Resume the driftkit audit on <repo> from _audit/master-ledger.md (or _audit/*-ledger.json).
Do NOT re-scan or re-check items already marked checked/FIXED_VERIFIED.
Audit only the next unchecked module/batch: <module-name>.
```

**Standalone CLI (no AI agent needed)**
```bash
python skills/drift-guard/scripts/preflight_guard.py /path/to/repo --changed --out _audit/guard-index.json
python skills/drift-core/scripts/discover_core.py /path/to/repo --out _audit/core-index.json
python skills/drift-sync/scripts/diff_backend_flutter.py /path/to/repo --out _audit/sync-index.json
python skills/drift-sec/scripts/scan_security.py /path/to/repo --out _audit/sec-index.json
python skills/drift-ux/scripts/scan_ui.py /path/to/repo --out _audit/ux-index.json
```
