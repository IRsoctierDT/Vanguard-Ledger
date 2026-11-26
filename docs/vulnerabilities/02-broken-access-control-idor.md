# VULN-02: Broken Object Level Authorization (IDOR) on Invoice Details

- **Severity:** Critical (CVSS 8.6)
- **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N`
- **OWASP Category:** OWASP A01:2021 — Broken Access Control (`CWE-639`)
- **Affected Endpoint:** `GET /api/v1/invoices/:id`
- **Status:** Remediated & Verified

---

## 1. What Was Broken

While the route required an authenticated session, it queried the database exclusively by sequential numeric `id` (`1001`, `1002`, `1003`) and returned the matching invoice without checking whether `invoice.owner_id` matched `req.user.id`.

**Affected Baseline (`vulnerable-app/routes.vulnerable.ts`):**

```typescript
const invoiceId = Number(req.params.id);
const invoice = findInvoiceById(invoiceId);
if (!invoice) {
  return res.status(404).json({ error: 'Invoice not found' });
}
return res.json({ invoice });
```

---

## 2. Why It Mattered

- **Horizontal privilege escalation:** Any standard customer could iterate sequential IDs and download other organizations' private invoices.
- **Sensitive banking exposure:** Invoices included private wire transfer instructions (`Routing 021000021 / Acct ****8841`) and confidential M&A advisory pricing.
- **Automated scraping risk:** Sequential integers made bulk exfiltration trivial with a basic loop.

---

## 3. What Was Changed

1. **Object-level authorization guard:** Verified `invoice.owner_id === req.user.id || req.user.role === 'admin'` before serializing any record.
2. **Strict parameter validation:** Validated `:id` with `InvoiceIdSchema` (`z.coerce.number().int().positive()`).
3. **Explicit HTTP `403 Forbidden`:** Returned a generic permission-denied response without exposing invoice fields.

**Remediated Implementation (`server/labEngine.ts`):**

```typescript
const idParsed = InvoiceIdSchema.safeParse(req.params.id);
if (!idParsed.success) {
  return res.status(400).json({ error: 'Invalid invoice identifier.' });
}

const invoice = queryParameterized<InvoiceRow>(db, 'SELECT * FROM invoices WHERE id = ?', [idParsed.data])[0];
if (!invoice) return res.status(404).json({ error: 'Invoice not found.' });

if (invoice.owner_id !== req.user.id && req.user.role !== 'admin') {
  return res.status(403).json({
    error: `Forbidden: You do not have permission to access invoice #${invoice.id}.`,
  });
}
```

---

## 4. Before / After Evidence

### Before Remediation (Cross-Tenant Record Exposed)

**Request (authenticated as `alex@acme.test`, User ID 2):**
```http
GET /api/v1/invoices/1001 HTTP/1.1
Host: vanguard-ledger.local
Authorization: Bearer <alex-user-2-token>
```

**Response (`200 OK`):**
```json
{
  "mode": "vulnerable",
  "invoice": {
    "id": 1001,
    "owner_id": 1,
    "invoice_number": "INV-1001",
    "client_name": "Globex Holdings Ltd.",
    "amount_cents": 4850000,
    "private_notes": "CONFIDENTIAL WIRE: Routing 021000021 / Acct ****8841 - Executive Retainer Q4"
  }
}
```

### After Remediation (Verified Blocked)

**Response (`403 Forbidden`):**
```json
{
  "mode": "remediated",
  "error": "Forbidden: You do not have permission to access invoice #1001."
}
```
