# VULN-07: Permissive CORS Reflection & Exposed Debug Config

- **Severity:** High (CVSS 8.1)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`
- **Category:** OWASP A02:2025 — Security Misconfiguration / API8 & API9 (CWE-942 / CWE-489)
- **Endpoint:** `GET /api/v1/debug/config`
- **Status:** Remediated

---

## 1. What Was Broken

The API middleware echoed any incoming `Origin` header directly into `Access-Control-Allow-Origin` paired with `Access-Control-Allow-Credentials: true`, and left an unauthenticated `/api/v1/debug/config` diagnostics endpoint mounted in production builds alongside default Express fingerprinting headers (`X-Powered-By`).

**Root Cause:** Reflecting untrusted `Origin` headers with credentials disables the browser Same-Origin Policy, while leaving development diagnostics routes enabled exposes internal topology and runtime flags.

**Affected File:** `vulnerable-app/routes.vulnerable.ts`

```typescript
// BEFORE: Reflects arbitrary Origin with credentials & exposes debug config
export function vulnerableCorsAndDebug(req: Request, res: Response) {
  const origin = req.headers.origin ?? '*';
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  return res.json({
    env: process.env.NODE_ENV,
    debugStackTraces: true,
    internalDbHost: '10.0.4.12:5432',
  });
}
```

---

## 2. Why It Mattered

Any malicious site visited by an authenticated Vanguard Ledger user could issue cross-origin credentialed requests (`fetch(..., { credentials: 'include' })`), read private invoice responses, and invoke state-changing API endpoints—while external scanners could enumerate internal hostnames and feature flags from `/api/v1/debug/config`.

**Business & Security Risk:**
- Cross-origin exfiltration of authenticated tenant billing records.
- Exposure of internal database hosts and disabled security flags via forgotten debug endpoints.
- Framework fingerprinting via `X-Powered-By` and missing `HSTS` / `nosniff` headers.

---

## 3. What Was Changed

Replaced arbitrary origin reflection with an explicit server-side origin allowlist (`TRUSTED_CORS_ORIGINS`), disabled `/api/v1/debug/*` routes in production (returning generic `404 Not Found`), and enforced hardened `Helmet` headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and removing `X-Powered-By`).

**Remediated File:** `server/security.ts`

```typescript
// AFTER: Explicit trusted origin allowlist + disabled debug routes
export const TRUSTED_CORS_ORIGINS = new Set<string>([
  'https://app.vanguard-ledger.test',
  'https://admin.vanguard-ledger.test',
]);

export function validateCorsOrigin(origin: string): { allowed: boolean; reason: string } {
  const trimmed = origin.trim();
  if (!trimmed || TRUSTED_CORS_ORIGINS.has(trimmed)) {
    return { allowed: true, reason: 'Trusted origin matched explicit allowlist.' };
  }
  return {
    allowed: false,
    reason: `Blocked untrusted Origin "${trimmed}": arbitrary reflection denied.`,
  };
}
```

---

## 4. Before / After Evidence

### Before (Vulnerable Baseline)
```http
GET /api/v1/debug/config HTTP/1.1
Origin: https://evil-billing.test

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://evil-billing.test
Access-Control-Allow-Credentials: true
X-Powered-By: Express 4.21.2
{"exposedDebugConfig":{"internalDbHost":"10.0.4.12:5432","debugStackTraces":true}}
```

### After (Remediated Implementation)
```http
GET /api/v1/debug/config HTTP/1.1
Origin: https://evil-billing.test

HTTP/1.1 403 Forbidden
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000; includeSubDomains
{"error":"Blocked untrusted Origin \"https://evil-billing.test\": arbitrary origin reflection with credentials is denied.","debugEndpointDisabled":true}
```
