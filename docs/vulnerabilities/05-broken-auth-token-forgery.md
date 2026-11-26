# VULN-05: Unsigned Bearer Token Forgery & Unsalted Password Hashing

- **Severity:** High (CVSS 9.1)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **OWASP Category:** OWASP A07:2021 — Identification & Authentication Failures (`CWE-347`)
- **Affected Endpoint:** `POST /api/v1/auth/verify` & Auth Middleware
- **Status:** Remediated & Verified

---

## 1. What Was Broken

1. **Unsigned session tokens:** Authentication middleware Base64-decoded the `Authorization: Bearer` header and trusted the resulting JSON claims (`userId`, `email`, `role`) directly without checking an HMAC signature or token expiration.
2. **Unsalted fast password hashes:** Passwords were hashed with unsalted SHA-256 and compared with `===` instead of a memory-hard KDF and constant-time comparison.
3. **No rate limiting:** Authentication endpoints accepted unlimited attempts per IP.

**Affected Baseline (`vulnerable-app/routes.vulnerable.ts`):**

```typescript
export function vulnerableVerifyBearerToken(authHeader: string) {
  const token = authHeader.replace(/^Bearer\s+/i, '');
  return JSON.parse(Buffer.from(token, 'base64').toString('utf8'));
}
```

---

## 2. Why It Mattered

- **Zero-credential admin takeover:** Any unauthenticated attacker could Base64-encode `{"userId":3,"email":"admin@vanguard.test","role":"admin"}` and impersonate the platform administrator immediately.
- **Offline password cracking:** Unsalted SHA-256 digests are vulnerable to high-speed GPU cracking and rainbow tables.
- **Credential stuffing:** Absence of rate limiting enabled automated brute-force login campaigns.

---

## 3. What Was Changed

1. **HMAC-SHA256 signed tokens:** Implemented `signAccessToken()` and `verifyAccessToken()` using `process.env.SESSION_SECRET` (with ephemeral 256-bit `crypto.randomBytes(32)` fallback in memory), verified via `crypto.timingSafeEqual` and enforced `exp` timestamps.
2. **Memory-hard salted password hashing:** Replaced SHA-256 with `crypto.scryptSync` (`N=16384, r=8, p=1`) plus a unique 16-byte random salt per user and `crypto.timingSafeEqual`.
3. **Express rate limiting:** Added `express-rate-limit` middleware on `/api` routes with standard `RateLimit` headers.

**Remediated Implementation (`server/security.ts`):**

```typescript
const expectedSig = crypto
  .createHmac('sha256', getSigningSecret())
  .update(encodedPayload)
  .digest('base64url');

if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
  return { valid: false, reason: 'Invalid or forged Bearer token: cryptographic HMAC-SHA256 signature verification failed.' };
}
```

---

## 4. Before / After Evidence

### Before Remediation (Forged Admin Token Accepted)

**Request:**
```http
POST /api/v1/auth/verify HTTP/1.1
Authorization: Bearer eyJ1c2VySWQiOjMsImVtYWlsIjoiYWRtaW5AdmFuZ3VhcmQudGVzdCIsInJvbGUiOiJhZG1pbiJ9
```

**Response (`200 OK`):**
```json
{
  "mode": "vulnerable",
  "authenticated": true,
  "user": { "userId": 3, "email": "admin@vanguard.test", "role": "admin" },
  "signatureChecked": false
}
```

### After Remediation (Verified Blocked)

**Response (`401 Unauthorized`):**
```json
{
  "mode": "remediated",
  "authenticated": false,
  "error": "Malformed token: missing cryptographic HMAC-SHA256 signature segment."
}
```
