---
name: drift-sync
description: Audit real parity between any backend API and its Flutter client across routes, HTTP verbs, request/response payloads, live data wiring (no fake/mock data), and role-based access control (RBAC) / permissions. Runs a zero-dependency Python diff script first for maximum accuracy and low token cost. Use when checking backend-to-Flutter sync, API mismatches, missing endpoints, model parsing bugs, or RBAC drift.
---

# drift-sync — Backend <-> Flutter Parity & RBAC Audit

Follow the shared evidence contract (`references/evidence-contract.md`) and engineering laws (`references/ai-engineering-laws.md`): never assume parity, never fake confirmations, and never hardcode endpoints, role names, or paths. Discover both sides dynamically.

## Rules
- **Run the dual-side diff script first.** Do not dump full route or Dart files into context.
- **Read narrow slices on BOTH sides** before reporting any mismatch.
- **Audit first, fix later.** Keep audit and remediation as separate turns.

## Workflow

### Phase 0 — Dual-Side Discovery
1. Run:
   ```bash
   python scripts/diff_backend_flutter.py <repo-root> --out _audit/sync-index.json
   ```
   Pass `--backend <dir>` / `--flutter <dir>` only if auto-detection misses a monorepo layout.
2. Read `_audit/sync-index.json` `summary`, `rbac`, and relevant project docs (`README*`, `AGENTS*`, `URL_MAP*`, `API*`).
3. Confirm both roots and list feature areas in scope.

### Phase 1 — Endpoint Diff Triage
Read `diff` in `_audit/sync-index.json`:
- `verb_mismatches`: exact route exists on both sides with different HTTP verbs
- `flutter_only`: Flutter calls an endpoint not found in backend index (verify dynamic/prefix routes before confirming 404)
- `backend_only`: backend endpoints with no Flutter call (flag only core/mobile-relevant missing wiring; note web-only/admin-only exclusions honestly)

### Phase 2 — Payload, Type & Real-Data Audit (Batched by Feature)
For each matched endpoint group, open narrow line windows on BOTH backend and Flutter:
1. **Path & Verb**: URL prefix, trailing slash, param order, query param names.
2. **Request Payload**: required validated keys sent by Flutter; exact spelling; types; multipart upload keys; pagination/filter params.
3. **Response Payload**: Flutter `fromJson` parses the real envelope (`data`, `meta`, nested objects, nullable fields, empty `[]` vs `null`, error shapes `401/403/404/422/429/500`). Flag silent defaults that mask missing keys.
4. **Live Data vs Mock Data**: inspect `flutter_mock_hints` from the index plus providers returning static lists, dummy maps, or ignoring backend fields.
5. **State Refresh**: create/update/delete mutates or invalidates provider/cache state properly.

### Phase 3 — RBAC, Permissions & Module Gate Parity
Compare `rbac.backend_tokens` vs `rbac.flutter_tokens` and check actual route guards/policies:
- Flutter allows a screen/action that backend rejects (unexpected `403`).
- Flutter hides/blocks an action that backend permits.
- Backend route lacks auth/policy check that Flutter assumes exists.
- Role/permission key typo or case mismatch.
- Module/addon/plan toggle disabled on backend but still active in Flutter (or vice versa).

### Phase 4 — Report & Coverage Ledger
Use this finding format:
```text
[DS-001] <SEVERITY: CRITICAL|HIGH|MEDIUM|LOW> | <CONFIRMED|PROBABLE|NOT_CHECKED>
Feature: <module/endpoint>
Backend: <path:line> — <route/validator/policy>
Flutter: <path:line or MISSING (search pattern used)>
Impact: <one concrete sentence>
Fix: <minimal backend and/or Flutter change>
Verify: <curl/test/flutter analyze command>
```

End with Coverage Ledger: `matched / verb_mismatches / flutter_only / backend_only / checked / not_checked / blind_spots`.
