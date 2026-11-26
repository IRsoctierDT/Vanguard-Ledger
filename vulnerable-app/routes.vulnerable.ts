/**
 * AUDIT BASELINE SNAPSHOT — DO NOT MOUNT IN PRODUCTION
 *
 * This file preserves the original pre-remediation route handlers from
 * Vanguard Ledger v2.4 so reviewers can inspect each vulnerability directly
 * alongside the hardened implementation in /server/security.ts and /server/labEngine.ts.
 */

import crypto from 'node:crypto';
import path from 'node:path';
import type { Request, Response } from 'express';

// ---------------------------------------------------------------------------
// VULN-01: SQL Injection in Invoice Search (OWASP A03 / CWE-89)
// Broken: Raw template string interpolation into SQLite SELECT statement.
// ---------------------------------------------------------------------------
export function vulnerableSearchInvoices(req: Request, res: Response, db: { exec: (sql: string) => unknown[] }) {
  const q = String(req.query.q ?? '');
  const sql = `
    SELECT id, invoice_number, client_name, amount_cents, status
    FROM invoices
    WHERE client_name LIKE '%${q}%'
  `;
  const rows = db.exec(sql);
  return res.json({ count: rows.length, invoices: rows });
}

// ---------------------------------------------------------------------------
// VULN-02: Broken Object Level Authorization / IDOR (OWASP A01 / CWE-639)
// Broken: Authenticates caller but skips invoice.owner_id === req.user.id check.
// ---------------------------------------------------------------------------
export function vulnerableGetInvoiceById(
  req: Request,
  res: Response,
  findInvoiceById: (id: number) => Record<string, unknown> | undefined,
) {
  const invoiceId = Number(req.params.id);
  const invoice = findInvoiceById(invoiceId);
  if (!invoice) {
    return res.status(404).json({ error: 'Invoice not found' });
  }
  return res.json({ invoice });
}

// ---------------------------------------------------------------------------
// VULN-03: Mass Assignment & Privilege Escalation (OWASP API3 / CWE-915)
// Broken: Blindly merges entire req.body into user record without field allowlist.
// ---------------------------------------------------------------------------
export function vulnerableUpdateProfile(
  req: Request,
  res: Response,
  currentUser: Record<string, unknown>,
  saveUser: (user: Record<string, unknown>) => void,
) {
  const updated = Object.assign({}, currentUser, req.body);
  saveUser(updated);
  return res.json({ profile: updated });
}

// ---------------------------------------------------------------------------
// VULN-04: Stored XSS & Unvalidated URL Scheme (OWASP A03 / CWE-79)
// Broken: Stores unsanitized HTML & javascript: URIs rendered via raw HTML sink.
// ---------------------------------------------------------------------------
export function vulnerableAddInvoiceNote(
  req: Request,
  res: Response,
  saveNote: (invoiceId: string, html: string, url: string) => void,
) {
  const { noteHtml, referenceUrl } = req.body as { noteHtml: string; referenceUrl: string };
  saveNote(req.params.id, noteHtml, referenceUrl);
  return res.json({ renderedHtml: noteHtml, referenceUrl });
}

// ---------------------------------------------------------------------------
// VULN-05: Unsigned Bearer Token Forgery & Unsalted SHA-256 (OWASP A07 / CWE-347)
// Broken: Trusts Base64 JSON claims without HMAC signature or expiration check.
// ---------------------------------------------------------------------------
export function vulnerableVerifyBearerToken(authHeader: string): Record<string, unknown> {
  const token = authHeader.replace(/^Bearer\s+/i, '');
  return JSON.parse(Buffer.from(token, 'base64').toString('utf8')) as Record<string, unknown>;
}

export function vulnerableVerifyPassword(plain: string, storedSha256Hex: string): boolean {
  const digest = crypto.createHash('sha256').update(plain).digest('hex');
  return digest === storedSha256Hex;
}

// ---------------------------------------------------------------------------
// VULN-06: Path Traversal & SSRF Webhook Fetch (OWASP A01 & A10 / CWE-22, CWE-918)
// Broken: Unconfined path.join allows ../ traversal; outbound fetch allows 169.254.169.254.
// ---------------------------------------------------------------------------
export function vulnerableDownloadExport(req: Request, res: Response, exportsDir: string) {
  const requestedFile = String(req.query.file ?? '');
  const resolved = path.join(exportsDir, requestedFile);
  return res.sendFile(resolved);
}

export async function vulnerableTestWebhook(req: Request, res: Response) {
  const { webhookUrl } = req.body as { webhookUrl: string };
  const upstream = await fetch(webhookUrl);
  const preview = await upstream.text();
  return res.json({ status: upstream.status, preview });
}
