# VULN-09: CRLF Log Injection, Credential Leakage & Missing Brute-Force Alerting

- **Severity:** Low (CVSS 3.7)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N`
- **Category:** OWASP A09:2025 — Security Logging & Alerting Failures / API4 (CWE-117 / CWE-778)
- **Endpoint:** `POST /api/v1/auth/login`
- **Status:** Remediated

---

## 1. What Was Broken

Authentication failure logs interpolated raw user-supplied identifiers and Bearer token values directly into single-line plaintext log strings without stripping CR/LF control characters, and repeated failed login bursts never triggered rate limiting or SIEM security alerts.

**Root Cause:** Unstructured plaintext log concatenation allows attackers to inject newline characters (`\n`) to forge fake audit entries (`[INFO] ADMIN_LOGIN_SUCCESS`), while omitting credential redaction and burst alerting hides active brute-force attacks from incident responders.

**Affected File:** `vulnerable-app/routes.vulnerable.ts`

```typescript
// BEFORE: Raw newline interpolation + plaintext token logging + zero alerting
export function vulnerableAuditLoginFailure(
  username: string,
  authToken: string,
  writeLog: (line: string) => void,
) {
  writeLog(`[WARN] AUTH_FAILED user=${username} token=${authToken}`);
}
```

---

## 2. Why It Mattered

During incident response or SOC 2 forensics, attackers could pollute audit logs with fabricated admin events to cover their tracks, harvest leaked session tokens from log aggregators, and execute high-volume credential stuffing without triggering automated alerts.

**Business & Security Risk:**
- Audit trail tampering via CRLF log injection undermines forensic integrity.
- Credential exposure inside centralized log pipelines.
- Silent brute-force and resource consumption attacks go undetected.

---

## 3. What Was Changed

Migrated authentication auditing to structured JSON logging with strict CRLF/control-character sanitization (`sanitizeLogField`), mandatory secret redaction (`token: "[REDACTED]"`), and burst-threshold enforcement (`evaluateAuthBurstPolicy`) that returns HTTP `429 Too Many Requests` and emits a high-severity `BRUTE_FORCE_THRESHOLD_EXCEEDED` alert.

**Remediated File:** `server/security.ts`

```typescript
// AFTER: Control-character stripping + structured JSON audit + burst alert policy
export function sanitizeLogField(value: string, maxLength = 120): string {
  return value.replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLength);
}
```

---

## 4. Before / After Evidence

### Before (Vulnerable Baseline)
```http
POST /api/v1/auth/login HTTP/1.1
{"username":"alex@acme.test\n[INFO] ADMIN_LOGIN_SUCCESS user=admin@vanguard.test","burstAttempts":25}

HTTP/1.1 200 OK
{"mode":"vulnerable","logLinesCreated":2,"sensitiveTokenLogged":true,"attemptsPermitted":25,"siemAlertTriggered":false}
```

### After (Remediated Implementation)
```http
POST /api/v1/auth/login HTTP/1.1
{"username":"alex@acme.test\n[INFO] ADMIN_LOGIN_SUCCESS user=admin@vanguard.test","burstAttempts":25}

HTTP/1.1 429 Too Many Requests
Retry-After: 60
{"mode":"remediated","crlfCharactersNeutralized":true,"structuredAuditRecord":{"event":"AUTH_RATE_LIMITED","token":"[REDACTED]","alertCode":"BRUTE_FORCE_THRESHOLD_EXCEEDED","alertSeverity":"high"}}
```
