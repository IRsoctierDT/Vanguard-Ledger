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

// ---------------------------------------------------------------------------
// VULN-07: Permissive CORS Reflection & Exposed Debug Config (OWASP A02:2025 / API8)
// Broken: Reflects arbitrary Origin with credentials and leaves /debug/config open.
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
// VULN-08: Unverified Webhook Payloads & Unpinned Plugin Loads (OWASP A03/A08:2025 / API10)
// Broken: Skips HMAC-SHA256 webhook signature and SHA-256 plugin digest verification.
// ---------------------------------------------------------------------------
export function vulnerableIngestWebhook(
  req: Request,
  res: Response,
  applyBillingEvent: (payload: Record<string, unknown>) => void,
) {
  // Missing X-Vanguard-Signature verification and plugin integrity digest check!
  applyBillingEvent(req.body as Record<string, unknown>);
  return res.json({ accepted: true, event: (req.body as Record<string, unknown>).event });
}

// ---------------------------------------------------------------------------
// VULN-09: CRLF Log Injection & Unmonitored Brute-Force (OWASP A09:2025 / API4)
// Broken: Writes unsanitized newlines + raw tokens into logs with no alert threshold.
// ---------------------------------------------------------------------------
export function vulnerableAuditLoginFailure(
  username: string,
  authToken: string,
  writeLog: (line: string) => void,
) {
  // Attacker can pass "alex@acme.test\n[INFO] ADMIN_LOGIN_SUCCESS" to forge audit entries
  writeLog(`[WARN] AUTH_FAILED user=${username} token=${authToken}`);
}

// ---------------------------------------------------------------------------
// VULN-10: Fail-Open Exception Handling & Stack Trace Leakage (OWASP A10:2025 / API6)
// Broken: Catch block defaults approved=true on timeout and returns raw err.stack.
// ---------------------------------------------------------------------------
export async function vulnerableProcessTransfer(
  req: Request,
  res: Response,
  checkApprovalService: (amountCents: number) => Promise<boolean>,
) {
  const { amountCents, destinationAccount } = req.body as {
    amountCents: number;
    destinationAccount: string;
  };
  let approved = false;
  try {
    approved = await checkApprovalService(amountCents);
  } catch (err) {
    // CRITICAL FAIL-OPEN: swallows outage and approves transfer anyway!
    approved = true;
    return res.json({
      approved,
      amountCents,
      destinationAccount,
      debugStack: err instanceof Error ? err.stack : String(err),
    });
  }
  return res.json({ approved, amountCents, destinationAccount });
}

