# VULN-03: Mass Assignment & Privilege Escalation in Profile Update

- **Severity:** High (CVSS 8.8)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`
- **OWASP Category:** OWASP API3:2023 — Broken Object Property Level Authorization (`CWE-915`)
- **Affected Endpoint:** `PATCH /api/v1/profile`
- **Status:** Remediated & Verified

---

## 1. What Was Broken

The profile editing handler merged the entire untrusted `req.body` JSON payload into the user record via `Object.assign({}, currentUser, req.body)`. Because privileged fields (`role`, `planTier`, `isVerified`) lived on the same object, any caller could include them in a profile update request.

**Affected Baseline (`vulnerable-app/routes.vulnerable.ts`):**

```typescript
const updated = Object.assign({}, currentUser, req.body);
saveUser(updated);
return res.json({ profile: updated });
```

---

## 2. Why It Mattered

- **Vertical privilege escalation:** A standard member (`role: "member"`) could promote themselves to `role: "admin"` in a single HTTP request.
- **Entitlement & billing bypass:** Free/starter accounts could self-assign `planTier: "enterprise"` without payment verification.
- **Full platform compromise:** Once escalated to `admin`, the attacker gained access to administrative controls across all tenants.

---

## 3. What Was Changed

1. **Strict Zod allowlist DTO:** Defined `ProfileUpdateSchema = z.object({ displayName, department }).strict()`, which immediately rejects any unrecognized or privileged key.
2. **Explicit column updates:** Destructured only validated `displayName` and `department` fields into a parameterized `UPDATE` query.

**Remediated Implementation (`server/security.ts` & `server/labEngine.ts`):**

```typescript
export const ProfileUpdateSchema = z
  .object({
    displayName: z.string().trim().min(2).max(60),
    department: z.string().trim().min(2).max(40),
  })
  .strict();

const parsed = ProfileUpdateSchema.safeParse(req.body);
if (!parsed.success) {
  return res.status(400).json({ error: parsed.error.issues.map((i) => i.message).join('; ') });
}
```

---

## 4. Before / After Evidence

### Before Remediation (Role Escalated to Admin)

**Request:**
```http
PATCH /api/v1/profile HTTP/1.1
Content-Type: application/json

{
  "displayName": "Alex Rivera",
  "department": "Operations",
  "role": "admin",
  "planTier": "enterprise"
}
```

**Response (`200 OK`):**
```json
{
  "mode": "vulnerable",
  "profile": {
    "id": 2,
    "email": "alex@acme.test",
    "role": "admin",
    "planTier": "enterprise"
  }
}
```

### After Remediation (Verified Blocked)

**Response (`400 Bad Request`):**
```json
{
  "mode": "remediated",
  "error": "Unrecognized key(s) in object: 'role', 'planTier'",
  "persistedRole": "member",
  "persistedPlanTier": "starter"
}
```
