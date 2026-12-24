---
name: drift-sec
description: Defensive security and vulnerability audit across any backend and Flutter codebase covering secrets exposure, OWASP Web/API/Mobile flaws, multi-tenant/IDOR isolation, auth bypass, injection, insecure local storage, and TLS/cleartext leaks. Runs a secret-redacting Python scanner first. Use when asked for security audits, leak checks, vulnerability scans, tenant isolation checks, or pre-release hardening.
---

# drift-sec — Backend <-> Flutter Security & Leak Audit

Follow the shared evidence contract (`references/evidence-contract.md`) and engineering laws (`references/ai-engineering-laws.md`): defensive audit only. Never generate exploits, never exfiltrate data, and NEVER print real secret values—redact them (`ab12...<REDACTED>`). Never claim a codebase is "100% secure."

## Rules
- **Run the secret-redacting scanner first.** Never dump `.env`, keystores, or raw credentials into context.
- **Verify every candidate hit in surrounding code** to kill false positives before reporting.
- **Trace real data flow** (source -> check/middleware -> sink).

## Workflow

### Phase 0 — Threat Surface & Security Docs
1. Run:
   ```bash
   python scripts/scan_security.py <repo-root> --out _audit/sec-index.json
   ```
2. Read security docs (`PROJECT_SECURITY*`, `SECURITY*`, `AGENTS*`) and locate auth config, tenant/ownership boundary (`store_id`, `org_id`, `tenant_id`, `user_id`), payment/admin/webhook routes, and Flutter manifest/network configs (`AndroidManifest.xml`, `Info.plist`).

### Phase 1 — Triage & Eliminate False Positives
Read `_audit/sec-index.json` grouped by severity (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`).
For each hit, read 20–40 lines of context and verify:
- Does untrusted input actually reach the sink?
- Is there upstream auth/policy/scope protection blocking it?
- Is a secret actually live or just a placeholder/env lookup?
Rule out false positives in one line; promote real issues.

### Phase 2 — Cross-Boundary Security Checks (Not Caught by Regex Alone)
Manually check high-risk flows discovered in Phase 0:
1. **Multi-tenant / IDOR**: direct ID lookups without ownership/tenant scope; cross-tenant fallbacks (e.g., `first()` record fallback); admin/impersonation guards.
2. **Client-Side Trust**: backend trusting client-supplied `price`, `total`, `discount`, `role`, `tenant_id`, `user_id`, or payment status without server-side recomputation.
3. **Webhooks & Public Routes**: HMAC/signature verification, replay protection, strict tenant resolution.
4. **Auth & Token Lifecycle**: logout revocation, token expiry/refresh, no tokens in URL query strings, rate limiting on login/OTP/paid APIs.
5. **Uploads & Exports**: MIME + extension + size validation, safe storage path, no script execution.
6. **Flutter Mobile Hardening**: secure storage vs `SharedPreferences`, exported Android components, deep-link validation, WebView JS bridges, debug logging.

### Phase 3 — Report & Hardening Ledger
Use this finding format:
```text
[DSEC-001] <SEVERITY: CRITICAL|HIGH|MEDIUM|LOW> | <CWE-XXX> | <CONFIRMED|PROBABLE|RUNTIME_CHECK_NEEDED>
Location: <path:line> (redacted snippet only)
Precondition: <who/what is required>
Impact: <one concrete sentence>
Fix: <minimal safe remediation>
Verify: <specific test or check>
```

End with Coverage Ledger: files scanned, confirmed/probable/ruled-out counts, and explicit blind spots (infra/firewall, cloud IAM, third-party SaaS settings, compiled native libs).
