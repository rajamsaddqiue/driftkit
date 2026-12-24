---
name: drift-ux
description: Audit UI/UX quality, hardcoded colors/strings/currency/brand values, theme-token drift (light/dark mode), mock/placeholder data, missing loading/empty/error states, accessibility, and backend-to-Flutter display parity in any web and Flutter codebase. Runs a zero-dependency Python UI scanner first. Use when asked for UI/UX audits, hardcoded value scans, theme checks, or pre-release polish verification.
---

# drift-ux — Backend <-> Flutter UI/UX & Dynamic Data Audit

Follow the shared evidence contract (`references/evidence-contract.md`) and engineering laws (`references/ai-engineering-laws.md`): never invent visual findings for screens you did not run or render. Separate `CONFIRMED` static code findings from `RUNTIME_CHECK_NEEDED` items. Discover the project's actual theme tokens and dynamic branding rules first—zero hardcoded colors or design rules.

## Rules
- **Run the UI scanner first.** Do not load entire view/screen trees into context.
- **Read the project's actual theme/token files** before flagging color or copy drift.
- **Flag real user impact**, not stylistic nitpicks.

## Workflow

### Phase 0 — Design System & Dynamic Source Discovery
1. Run:
   ```bash
   python scripts/scan_ui.py <repo-root> --out _audit/ux-index.json
   ```
2. Read `_audit/ux-index.json` `summary` and `theme_files`.
3. Inspect relevant docs (`AGENTS*`, `DESIGN*`, `README*`) and the project's theme/token definitions (CSS variables, Flutter `ThemeData`/color extensions, remote branding/CMS config, i18n setup).
4. Emit a compact Design Contract Summary (max 20 lines).

### Phase 1 — Hardcode & Theme Drift Triage
Inspect `sample_hits` in `_audit/ux-index.json`:
- Hardcoded hex/fixed colors bypassing semantic tokens (check light/dark mode contrast breakage).
- Hardcoded currency amounts, brand/store names, support contacts, URLs, or tax/discount labels that should come from backend config.
- Placeholder strings, lorem ipsum, dummy chart/list data, or user-visible `TODO`/`FIXME`.
- Raw user-facing strings bypassing i18n where the repo uses localization.

### Phase 2 — Screen State, Flow & Parity Audit (Worst Screens First)
Use `top_screens_to_review` in `_audit/ux-index.json` to inspect priority screens (narrow slices):
1. **Four Required States**: Loading, Empty (with next action), Error (actionable retry, no raw exception/stack trace), Populated (real data).
2. **Forms & Mutations**: inline validation, disabled submit while in-flight, confirmation on destructive actions, honest success/error feedback.
3. **Overflow & Responsiveness**: fixed pixel sizes, unbounded flex/scroll layouts, missing `SafeArea`/`SingleChildScrollView`/text truncation -> tag as `RUNTIME_CHECK_NEEDED` unless provably broken.
4. **Accessibility**: `IconButton`/icon-only actions missing tooltip/semantic label, low-contrast token pairings, small tap targets.
5. **Backend <-> Flutter UI Parity**: currency symbol, decimal precision, billing cycle labels (e.g. `/ month`), status badges, image fallbacks, and CMS/branding values match across web/backend and Flutter.

### Phase 3 — Report & Coverage Ledger
Use this finding format:
```text
[DUX-001] <SEVERITY: CRITICAL|HIGH|MEDIUM|LOW> | <CONFIRMED|RUNTIME_CHECK_NEEDED|NOT_CHECKED>
Platform: <Backend/Web | Flutter | Both>
Evidence: <path:line> — <exact snippet/state gap>
Impact: <one concrete sentence>
Fix: <minimal edit using the repo's actual semantic tokens/config source>
Verify: <analyzer/build/visual check>
```

End with Coverage Ledger: `ui_files_scanned / screens_profiled / checked / runtime_check_needed / not_checked`.
