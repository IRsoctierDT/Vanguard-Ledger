# VULN-06: Path Traversal in Invoice Export & SSRF in Webhook Preview

- **Severity:** Medium (CVSS 7.5)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N`
- **OWASP Category:** OWASP A10:2021 — SSRF & A01 Path Traversal (`CWE-22` / `CWE-918`)
- **Affected Endpoints:** `GET /api/v1/exports?file=` & `POST /api/v1/webhooks/test`
- **Status:** Remediated & Verified

---

## 1. What Was Broken

1. **Path traversal:** The export download route passed `req.query.file` directly to `path.join(EXPORTS_DIR, file)`, allowing `../../.env` to escape the exports directory.
2. **Server-Side Request Forgery (SSRF):** The webhook connectivity tester called `fetch(req.body.webhookUrl)` on arbitrary user-supplied URLs without restricting protocol or blocking internal/cloud metadata IP ranges (`169.254.169.254`, `127.0.0.1`, `10.0.0.0/8`).

**Affected Baseline (`vulnerable-app/routes.vulnerable.ts`):**

```typescript
const resolved = path.join(exportsDir, String(req.query.file ?? ''));
return res.sendFile(resolved);

const upstream = await fetch(req.body.webhookUrl);
```

---

## 2. Why It Mattered

- **Server secret disclosure:** Directory traversal allowed authenticated tenants to read `.env` files, database credentials, and host system files.
- **Cloud IAM compromise:** Reaching `http://169.254.169.254/latest/meta-data/` via SSRF exposes cloud instance metadata tokens and internal VPC services.

---

## 3. What Was Changed

1. **Strict filename allowlist + canonical confinement:** Enforced regex `^[a-zA-Z0-9_-]+\.pdf$` and verified `path.resolve(baseDir, file).startsWith(path.resolve(baseDir) + path.sep)`.
2. **SSRF protocol & CIDR guard:** Parsed webhook URLs with `new URL()`, enforced `https:` only, rejected embedded credentials, and blocked `localhost`, `.internal`, IPv4 loopback (`127.0.0.0/8`), link-local metadata (`169.254.0.0/16`), RFC 1918 private blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and IPv6 loopback/ULA.

**Remediated Implementation (`server/security.ts`):**

```typescript
export function validateSafeExportFilename(filename: string, baseDir: string) {
  if (!/^[a-zA-Z0-9_-]+\.pdf$/.test(filename.trim())) {
    return { allowed: false, reason: 'Blocked: filename failed strict PDF allowlist.' };
  }
  const normalizedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(normalizedBase, filename.trim());
  if (!resolvedTarget.startsWith(normalizedBase + path.sep)) {
    return { allowed: false, reason: 'Blocked: resolved path escaped base directory.' };
  }
  return { allowed: true, resolvedPath: resolvedTarget };
}
```

---

## 4. Before / After Evidence

### Before Remediation (Boundary Escape & Internal SSRF Permitted)

**Request:**
```json
{
  "file": "../../.env",
  "webhookUrl": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
}
```

**Response (`200 OK` in isolated sandbox):**
```json
{
  "mode": "vulnerable",
  "resolvedVirtualPath": "/srv/vanguard/.env",
  "escapedExportsDir": true,
  "ssrfInternalTargetReached": true
}
```

### After Remediation (Verified Blocked)

**Response (`400 Bad Request`):**
```json
{
  "mode": "remediated",
  "fileCheck": {
    "allowed": false,
    "reason": "Blocked: filename must match strict allowlist ^[a-zA-Z0-9_-]+\\.pdf$ (traversal characters denied)."
  },
  "webhookCheck": {
    "allowed": false,
    "reason": "Blocked: protocol \"http:\" is forbidden; only https:// destinations are allowed."
  }
}
```
