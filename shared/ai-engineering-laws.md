# AI Engineering Laws & Anti-Drift Boundaries

These laws exist to stop the exact, recurring failure modes of AI coding agents during "vibe coding", debugging, and refactoring. Every law targets a real defect class — not style preference.

## Law 1 — Ground Truth Before Code (Anti-Hallucination)
- Never invent file paths, route URLs, HTTP verbs, table columns, config keys, env vars, library APIs, or CLI flags.
- Before calling a function, package, or endpoint, verify its exact signature and version in the repository (`composer.json`, `package.json`, `pubspec.yaml`, `pyproject.toml`, `go.mod`, lockfiles, or the actual source file).
- If a symbol or requirement is missing or ambiguous, stop and inspect (or ask the user) instead of guessing and writing defensive fiction.

## Law 2 — Zero Fake, Static, or Placeholder Code
- Never ship `lorem ipsum`, dummy arrays, hardcoded mock responses, `Future.delayed` fake loading, `TODO: implement later`, empty stubs, or silent fallback records in production paths.
- Never replace a broken real API/DB call with a hardcoded sample response to make the UI "look working."
- Never hardcode currency symbols, amounts, brand names, tenant IDs, URLs, credentials, or feature flags that belong in backend config, env vars, i18n, or theme tokens.
- If real data is unavailable during development, fail loudly with an honest error state or explicitly gate dev-only fixtures behind a test/seed boundary outside production runtime.

## Law 3 — Contract-First Cross-Boundary Parity
Whenever touching any boundary (DB <-> Model <-> Validator <-> API <-> Client UI, or Caller <-> Callee):
- Verify both sides directly in the same pass: exact route path, HTTP verb, query params, request keys, response envelope (`data`, `meta`, errors), nullability, enum values, and casing (`snake_case` vs `camelCase`).
- Never mask missing or renamed backend keys with silent defaults (`json['price'] ?? 0`, `data || []`) unless null/missing is an intentional, documented contract.
- Validate and explicitly allowlist request fields on the server (no `$request->all()`, no unfiltered `{ ...req.body }` spread into ORM writes).

## Law 4 — Minimal Diff & Zero Bloat (Anti-Over-Engineering)
- Write the smallest change that completely solves the root cause.
- Do not add speculative abstractions, wrapper classes, factories, unused config flags, or "future-proofing" helpers with a single caller.
- Do not leave behind unused imports, unused variables, dead regexes, unreachable branches, commented-out code, or obsolete files.
- Do not refactor unrelated code in the same change as a bug fix or feature task.

## Law 5 — Root-Cause Debugging (Never Patch Symptoms)
- Read the real error message, stack trace, or failing test output before forming a hypothesis.
- Never silence an error with an empty `catch`, `catch (_) {}`, `@` suppression, or `or null` fallback just to make a crash disappear.
- Never change a test just to make broken production code pass (unless the test assertion itself contradicts the verified spec).
- Fix the single upstream source of truth instead of adding downstream patches at multiple call sites.

## Law 6 — Security & Tenant Isolation by Default
- Scope every data read, update, and delete by authenticated user/tenant/org ownership on the server. Never rely on client-supplied `user_id`, `tenant_id`, `role`, `price`, `discount`, `total`, or `payment_status`.
- Recompute totals, permissions, and state transitions server-side inside transactions where race conditions matter.
- Parameterize all SQL queries; escape all HTML/UI output; verify webhook signatures/HMAC and replay protection; validate upload MIME, extension, size, and storage path.
- Never disable TLS verification, never use `APP_DEBUG=true` or wildcard CORS with credentials in production, and never store tokens/secrets in `SharedPreferences`, `localStorage` (when HttpOnly cookies apply), URL query strings, logs, or source code.

## Law 7 — Real UI/State Completeness
Every data-driven screen, form, or async workflow must handle:
- **Loading**: real in-flight state (no layout shift where avoidable; disable duplicate submits).
- **Empty**: clear message + concrete next action (distinguished from error and null).
- **Error**: honest, actionable retry message — never raw stack traces or swallowed exceptions.
- **Populated**: real backend data matching server formatting (currency, decimals, locale, timezone, status badges).
- **Accessibility**: semantic labels/tooltips on icon-only controls, keyboard reachability, theme-token contrast (light & dark mode).

## Law 8 — Pre-Flight & Post-Edit Proof Loop
1. **Plan (brief)**: state exact files to touch and what single risk/contract each edit covers.
2. **Read target slice**: inspect 20–60 lines around each edit site; reuse existing helpers/tokens/patterns.
3. **Edit minimally**: one cohesive change at a time; zero placeholders, zero dead code, zero unrelated edits.
4. **Verify honestly**: run the real scanner/test/typecheck/build command and report exact command + exit status + remaining blind spots.

## Law 9 — Low-Token Discipline
- Prefer deterministic scripts (`scripts/*.py`) and targeted searches over loading whole directories.
- Never dump large JSON/log files wholesale into context; filter to the failing or top-severity items.
- Prefer one concise evidence-backed line over a paragraph of filler.
- Stop as soon as the task is complete and verified.

## Anti-Pattern Quick Lookup

| Common AI Mistake | Required Law |
| :--- | :--- |
| Invented method, route, or config key | Law 1 (inspect actual source/manifest) |
| Hardcoded sample list or `TODO` left in app code | Law 2 (real data or explicit error) |
| `json['x'] ?? 0` hiding backend key rename | Law 3 (fix key parity on both sides) |
| Extra wrapper/helper/commented-out old code | Law 4 (minimal diff, delete dead code) |
| Empty `catch {}` or symptom patch in UI | Law 5 (trace and fix root cause) |
| Trusting client `price` / missing `tenant_id` scope | Law 6 (server-side recompute + scope) |
| Missing Loading/Empty/Error state or raw error dump | Law 7 (all 4 states + safe copy) |
| Saying "fixed!" or "100% secure!" without running checks | Law 8 + Evidence Contract §2 |
| Reading entire codebase into context | Law 9 (scripts scan; LLMs reason) |
