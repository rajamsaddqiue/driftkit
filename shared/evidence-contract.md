# Evidence Contract & Verification Protocol

Every `driftkit` skill (`drift-core`, `drift-sync`, `drift-sec`, `drift-ux`) follows this contract. No exceptions.

## 1. Zero-Hallucination Evidence Rule

Every finding MUST include:
- **ID**: `<PREFIX>-<NNN>` (`DC-001`, `DS-001`, `DSEC-001`, `DUX-001`)
- **Severity**: `CRITICAL` | `HIGH` | `MEDIUM` | `LOW`
- **Status**:
  - `CONFIRMED` — Both sides (or the exact defective line + surrounding context) were directly read and verified.
  - `PROBABLE` — One side uses dynamic dispatch, reflection, runtime config, or code generation that cannot be statically resolved.
  - `RUNTIME_CHECK_NEEDED` — Static code suggests an issue (e.g., layout overflow, contrast, runtime webhook auth) that requires live execution to confirm.
  - `NOT_CHECKED` — Not inspected in this run.
- **Evidence A**: Exact `relative/path:line` and verbatim symbol/key/route.
- **Evidence B**: Matching `relative/path:line` (or `MISSING` with the exact search query/index key checked).
- **Impact**: One concrete sentence explaining what breaks for a user, tenant, or system.
- **Fix**: Minimal root-cause change citing exact file and line target.
- **Verify**: Exact command, curl request, or test needed to confirm the fix.

If you did NOT read the file or run the script/command, you MUST NOT mark an item `PASS`, `CLEAN`, `FIXED`, or `CONFIRMED`.

## 2. Token Budget Discipline

1. **Scripts scan; LLMs reason.** Run the skill's Python script in `scripts/` first. Read the compact JSON report in `_audit/`. Never read entire source directories into context.
2. **Narrow slices only.** Open only the exact line windows flagged by the JSON report (typically 20–60 lines around each hit).
3. **Batch by module.** Complete one module/feature group per pass, persist results to `_audit/ledger.json`, then move to the next.
4. **Never audit and edit in one pass** unless the user explicitly asks for fixes. Complete the verified ledger first, then fix one ID at a time and re-verify.

## 3. Secret Redaction

Never print, copy, or commit live secrets, tokens, private keys, passwords, or `.env` values. Always emit redacted previews (`ab12...<REDACTED>`).

## 4. Honest Coverage Ledger

Every final report MUST end with:
```text
Coverage:
- Total discovered: <N>
- Checked (verified): <N>
- Confirmed findings: <N> (CRITICAL: a, HIGH: b, MEDIUM: c, LOW: d)
- Probable / Runtime check needed: <N>
- Not checked: <N> (list exact modules/areas skipped)
- Blind spots: <runtime-only paths, external services, compiled binaries>
```
Never claim "zero bugs", "100% secure", or "fully verified" without runtime execution evidence.

## 5. Finding State Lifecycle

`OPEN` -> `FIXED_PENDING_VERIFY` -> `FIXED_VERIFIED` (only after running the verification command and observing pass output) or `WONT_FIX` (with reason).
