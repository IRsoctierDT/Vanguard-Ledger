# VULN-01: SQL Injection in Invoice Search Endpoint

- **Severity:** Critical (CVSS 9.8)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **OWASP Category:** OWASP A03:2021 — Injection (`CWE-89`)
- **Affected Endpoint:** `GET /api/v1/invoices/search?q=`
- **Status:** Remediated & Verified

---

## 1. What Was Broken

The invoice search endpoint accepted the `q` query string parameter directly from `req.query` and concatenated it into a raw SQLite `SELECT` statement using a template literal. No query parameterization, input length check, or tenant isolation (`owner_id`) clause was enforced.

**Affected Baseline (`vulnerable-app/routes.vulnerable.ts`):**

```typescript
const q = String(req.query.q ?? '');
const sql = `
  SELECT id, invoice_number, client_name, amount_cents, status
  FROM invoices
  WHERE client_name LIKE '%${q}%'
`;
const rows = db.exec(sql);
```

Because user-supplied characters were placed directly inside SQL string delimiters, an attacker could inject single quotes (`'`), boolean tautologies (`OR '1'='1`), or `UNION SELECT` statements to execute arbitrary read queries against other tables.

---

## 2. Why It Mattered

- **Cross-tenant data leakage:** Any authenticated member could bypass client filtering and retrieve every organization's invoices.
- **Credential table exfiltration:** A single `UNION SELECT` query returned every row of the `users` table (emails, roles, and password digests) inside the JSON invoice array.
- **Compliance exposure:** Direct compromise of tenant financial data violates SOC 2 and GDPR confidentiality controls.

---

## 3. What Was Changed

1. **Parameterized prepared statements:** Replaced string interpolation with positional `?` bind parameters via `db.prepare(...)` and `stmt.bind(...)`, ensuring SQLite treats caller input strictly as literal data.
2. **Strict Zod validation:** Validated `q` against `InvoiceSearchSchema` (`z.string().trim().max(80)`).
3. **Server-side tenant scoping:** Added `WHERE owner_id = ?` bound to the verified server session identity (`req.user.id`).
4. **LIKE wildcard escaping:** Escaped `%`, `_`, and `\` with `ESCAPE '\\'` to prevent pattern abuse.

**Remediated Implementation (`server/labEngine.ts`):**

```typescript
const parsed = InvoiceSearchSchema.safeParse({ q: rawQuery });
if (!parsed.success) {
  return res.status(400).json({ error: 'Invalid search query.' });
}

const escaped = parsed.data.q.replace(/[%_\\]/g, '\\$&');
const rows = queryParameterized(
  db,
  `SELECT id, invoice_number, client_name, amount_cents, status
   FROM invoices
   WHERE owner_id = ? AND client_name LIKE ? ESCAPE '\\'
   ORDER BY id ASC`,
  [req.user.id, `%${escaped}%`],
);
```

---

## 4. Before / After Evidence

### Before Remediation (Exploit Succeeded)

**Request:**
```http
GET /api/v1/invoices/search?q=' UNION SELECT id, email, password_hash, 0, role FROM users -- HTTP/1.1
Host: vanguard-ledger.local
Authorization: Bearer <alex-tenant-token>
```

**Response (`200 OK` — Users Table Leaked):**
```json
{
  "mode": "vulnerable",
  "count": 3,
  "invoices": [
    { "id": 1, "invoice_number": "sarah@globex.test", "client_name": "sha256:8c6976e5...", "amount_cents": 0, "status": "owner" },
    { "id": 2, "invoice_number": "alex@acme.test", "client_name": "sha256:5e884898...", "amount_cents": 0, "status": "member" },
    { "id": 3, "invoice_number": "admin@vanguard.test", "client_name": "sha256:240be518...", "amount_cents": 0, "status": "admin" }
  ]
}
```

### After Remediation (Verified Blocked)

**Response (`200 OK` — Bound as Literal Text, Zero Leakage):**
```json
{
  "mode": "remediated",
  "count": 0,
  "invoices": []
}
```
