# VULN-10: Fail-Open Authorization Exception & Edge-Case Error Leakage

- **Severity:** Medium (CVSS 5.9)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:N`
- **Category:** OWASP A10:2025 — Mishandling of Exceptional Conditions / API6 (CWE-636 / CWE-209)
- **Endpoint:** `POST /api/v1/transfers`
- **Status:** Remediated

---

## 1. What Was Broken

The ledger transfer handler wrapped its upstream approval policy check in a `try/catch` block that **failed open** (`approved = true`) whenever an unexpected exception or timeout occurred, failed to reject negative/non-finite transfer amounts, and serialized raw `err.stack` traces directly into the HTTP JSON response.

**Root Cause:** Poorly handled exceptional conditions defaulted to granting permission rather than denying safely (failing open), while missing numeric boundary validation permitted negative transfers and verbose error handlers leaked internal server paths.

**Affected File:** `vulnerable-app/routes.vulnerable.ts`

```typescript
// BEFORE: Fails open on approval service timeout & leaks raw stack trace
try {
  approved = await checkApprovalService(amountCents);
} catch (err) {
  approved = true; // CRITICAL FAIL-OPEN!
  return res.json({ approved, amountCents, destinationAccount, debugStack: err.stack });
}
```

---

## 2. Why It Mattered

If an attacker intentionally triggered a timeout or passed malformed edge-case values (such as `-500000` cents), the transfer endpoint either bypassed approval controls during partial outages or distorted account balances while exposing internal file paths and line numbers to aid further exploitation.

**Business & Security Risk:**
- Unauthorized ledger transfers approved during upstream service outages (fail-open).
- Financial balance manipulation via negative or out-of-range transfer amounts.
- Internal source paths and stack traces disclosed to external callers.

---

## 3. What Was Changed

Implemented strict `LedgerTransferSchema` validation (requiring positive finite integers capped at `$100,000.00` and strict `ACCT-XXXX` destination format) and rewrote exception handling to **fail closed** (`transferApproved: false`), roll back pending ledger writes, log full details server-side only, and return HTTP `503 Service Unavailable` with an opaque `correlationId`.

**Remediated File:** `server/security.ts`

```typescript
// AFTER: Strict finite positive bounds + fail-closed error handling
export const LedgerTransferSchema = z
  .object({
    amountCents: z.number().int().positive().max(10_000_000),
    destinationAccount: z.string().trim().regex(/^ACCT-[0-9]{4,8}$/),
    simulateApprovalTimeout: z.boolean().optional().default(false),
  })
  .strict();
```

---

## 4. Before / After Evidence

### Before (Vulnerable Baseline)
```http
POST /api/v1/transfers HTTP/1.1
{"amountCents":250000,"destinationAccount":"ACCT-9001","simulateApprovalTimeout":true}

HTTP/1.1 200 OK
{"mode":"vulnerable","transferApproved":true,"failOpenTriggered":true,"leakedExceptionStack":"Error: ApprovalServiceTimeout at verifyLedgerPolicy (/srv/vanguard/server/ledger.ts:142:11)..."}
```

### After (Remediated Implementation)
```http
POST /api/v1/transfers HTTP/1.1
{"amountCents":250000,"destinationAccount":"ACCT-9001","simulateApprovalTimeout":true}

HTTP/1.1 503 Service Unavailable
{"mode":"remediated","transferApproved":false,"error":"Transfer approval service is temporarily unavailable. Transaction rolled back safely.","correlationId":"err_vanguard_failclosed_01"}
```
