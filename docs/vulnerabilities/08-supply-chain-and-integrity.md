# VULN-08: Unverified Webhook Payloads & Third-Party Plugin Integrity

- **Severity:** High (CVSS 8.1)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Category:** OWASP A03:2025 — Software Supply Chain Failures & A08:2025 — Data Integrity Failures / API10 (CWE-345 / CWE-494)
- **Endpoint:** `POST /api/v1/webhooks/ingest`
- **Status:** Remediated

---

## 1. What Was Broken

The billing webhook ingestion endpoint accepted external `invoice.mark_paid` events without verifying an `X-Vanguard-Signature` HMAC-SHA256 header, and dynamically accepted third-party invoice renderer plugin descriptors without checking pinned SHA-256 lockfile integrity hashes.

**Root Cause:** Missing cryptographic authenticity checks on inbound webhook payloads and unpinned third-party dependency/plugin digests allow forged payment transitions and tampered upstream packages to execute unchecked.

**Affected File:** `vulnerable-app/routes.vulnerable.ts`

```typescript
// BEFORE: Accepts unsigned webhook events and unverified plugin manifests
export function vulnerableIngestWebhook(
  req: Request,
  res: Response,
  applyBillingEvent: (payload: Record<string, unknown>) => void,
) {
  applyBillingEvent(req.body as Record<string, unknown>);
  return res.json({ accepted: true, event: req.body.event });
}
```

---

## 2. Why It Mattered

An external attacker could forge an `invoice.mark_paid` webhook to settle unpaid invoices fraudulently, or substitute a compromised invoice-renderer plugin version/digest in the supply chain to execute malicious logic inside the billing pipeline.

**Business & Security Risk:**
- Fraudulent payment reconciliation via forged unsigned webhook events.
- Supply-chain compromise through tampered or unpinned third-party packages.
- Complete loss of ledger integrity without cryptographic provenance verification.

---

## 3. What Was Changed

Enforced constant-time HMAC-SHA256 webhook signature verification (`verifyWebhookSignature` using `crypto.timingSafeEqual`) against the raw request body, paired with a pinned SHA-256 plugin digest allowlist (`PINNED_PLUGIN_DIGESTS` / `verifyPinnedPluginManifest`) that rejects unpinned or tampered packages with HTTP `401 Unauthorized`.

**Remediated File:** `server/security.ts`

```typescript
// AFTER: Constant-time HMAC-SHA256 webhook verification + pinned SHA-256 lockfile check
export function verifyWebhookSignature(rawBody: string, providedSignature: string): boolean {
  const clean = providedSignature.replace(/^sha256=/i, '').trim();
  if (!clean) return false;
  const expected = signWebhookBody(rawBody);
  const a = Buffer.from(clean, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

---

## 4. Before / After Evidence

### Before (Vulnerable Baseline)
```http
POST /api/v1/webhooks/ingest HTTP/1.1
X-Vanguard-Signature: sha256=forged_invalid_signature
{"event":"invoice.mark_paid","invoiceId":1001,"pluginPackage":"evil-pdf-renderer@9.9.9","pluginIntegrity":"sha256-tampered"}

HTTP/1.1 200 OK
{"mode":"vulnerable","processedEvent":"invoice.mark_paid","signatureVerified":false,"integrityHashChecked":false}
```

### After (Remediated Implementation)
```http
POST /api/v1/webhooks/ingest HTTP/1.1
X-Vanguard-Signature: sha256=forged_invalid_signature

HTTP/1.1 401 Unauthorized
{"mode":"remediated","error":"Invalid or missing X-Vanguard-Signature HMAC-SHA256 header. Package \"evil-pdf-renderer@9.9.9\" is not present in the pinned production lockfile allowlist.","signatureValid":false,"pluginIntegrityValid":false}
```
