import path from 'node:path';
import { z } from 'zod';
import {
  escapeHtml,
  evaluateAuthBurstPolicy,
  InvoiceIdSchema,
  InvoiceNoteSchema,
  InvoiceSearchSchema,
  LedgerTransferSchema,
  PINNED_PLUGIN_DIGESTS,
  ProfileUpdateSchema,
  sanitizeLogField,
  signAccessToken,
  signWebhookBody,
  validateCorsOrigin,
  validateSafeExportFilename,
  validateSafeWebhookUrl,
  verifyAccessToken,
  verifyPinnedPluginManifest,
  verifyWebhookSignature,
} from './security.ts';
import { createEphemeralSandboxDb, queryParameterized, type InvoiceRow, type UserRow } from './sandboxDb.ts';

export type ExecutionMode = 'vulnerable' | 'remediated';

export interface LabExecutionRequest {
  vulnId: string;
  mode: ExecutionMode;
  payload: string;
  secondaryPayload?: string;
}

export interface LabExecutionResult {
  vulnId: string;
  mode: ExecutionMode;
  statusCode: number;
  statusText: string;
  verdict: 'exploited' | 'blocked' | 'allowed_legitimate';
  verdictLabel: string;
  summary: string;
  responseHeaders: Record<string, string>;
  responseBody: Record<string, unknown>;
  executionTrace: string[];
  durationMs: number;
}

export const LabTestRequestSchema = z.object({
  vulnId: z.enum([
    'VULN-01',
    'VULN-02',
    'VULN-03',
    'VULN-04',
    'VULN-05',
    'VULN-06',
    'VULN-07',
    'VULN-08',
    'VULN-09',
    'VULN-10',
  ]),
  mode: z.enum(['vulnerable', 'remediated']),
  payload: z.string().max(2000),
  secondaryPayload: z.string().max(1000).optional().default(''),
});

const VIRTUAL_SANDBOX_FILES: Record<string, string> = {
  '/srv/vanguard/exports/INV-1003.pdf': '%PDF-1.7 [Synthetic Invoice PDF INV-1003 — Acme Consulting Group — $6,400.00]',
  '/srv/vanguard/exports/INV-1004.pdf': '%PDF-1.7 [Synthetic Invoice PDF INV-1004 — Acme Cloud Services — $3,150.00]',
  '/srv/vanguard/.env': 'SESSION_SECRET=sandbox_example_secret_do_not_use\nDATABASE_URL=postgres://vanguard:sandbox@10.0.4.12:5432/ledger',
  '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nvanguard:x:1001:1001:sandbox-user:/srv/vanguard:/bin/sh',
};

const AUTHENTICATED_DEMO_CALLER = {
  userId: 2,
  email: 'alex@acme.test',
  role: 'member' as const,
};

function detectXssPatterns(note: string, referenceUrl: string): string[] {
  const hits: string[] = [];
  if (/<\s*script\b/i.test(note)) hits.push('Inline <script> tag');
  if (/\bon\w+\s*=/i.test(note)) hits.push('HTML event handler attribute (e.g. onerror / onload)');
  if (/<\s*(img|svg|iframe|object|embed)\b/i.test(note)) hits.push('Active HTML element injection');
  if (/^\s*(javascript|data|vbscript):/i.test(referenceUrl.trim())) {
    hits.push(`Executable URL scheme (${referenceUrl.trim().split(':')[0]}:)`);
  }
  return hits;
}

export async function runLabExecution(req: LabExecutionRequest): Promise<LabExecutionResult> {
  const startedAt = performance.now();

  switch (req.vulnId) {
    case 'VULN-01':
      return runSqlInjectionTest(req.mode, req.payload, startedAt);
    case 'VULN-02':
      return runIdorTest(req.mode, req.payload, startedAt);
    case 'VULN-03':
      return runMassAssignmentTest(req.mode, req.payload, startedAt);
    case 'VULN-04':
      return runXssTest(req.mode, req.payload, req.secondaryPayload ?? '', startedAt);
    case 'VULN-05':
      return runAuthTokenTest(req.mode, req.payload, startedAt);
    case 'VULN-06':
      return runPathTraversalAndSsrfTest(req.mode, req.payload, req.secondaryPayload ?? '', startedAt);
    case 'VULN-07':
      return runSecurityMisconfigTest(req.mode, req.payload, req.secondaryPayload ?? '', startedAt);
    case 'VULN-08':
      return runSupplyChainIntegrityTest(req.mode, req.payload, req.secondaryPayload ?? '', startedAt);
    case 'VULN-09':
      return runLoggingAndAlertingTest(req.mode, req.payload, req.secondaryPayload ?? '', startedAt);
    case 'VULN-10':
      return runExceptionalConditionsTest(req.mode, req.payload, startedAt);
    default:
      return {
        vulnId: req.vulnId,
        mode: req.mode,
        statusCode: 400,
        statusText: 'Bad Request',
        verdict: 'blocked',
        verdictLabel: 'Unsupported test ID',
        summary: 'Unknown vulnerability identifier.',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: { error: 'Unknown vulnerability ID' },
        executionTrace: ['Rejected unknown vulnerability identifier.'],
        durationMs: Math.round(performance.now() - startedAt),
      };
  }
}

async function runSqlInjectionTest(
  mode: ExecutionMode,
  rawQuery: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const db = await createEphemeralSandboxDb();
  try {
    if (mode === 'vulnerable') {
      const sql = `SELECT id, invoice_number, client_name, amount_cents, status FROM invoices WHERE client_name LIKE '%${rawQuery}%'`;
      const trace = [
        `Caller: ${AUTHENTICATED_DEMO_CALLER.email} (userId=${AUTHENTICATED_DEMO_CALLER.userId}, role=member)`,
        `Engine: Ephemeral in-memory SQLite (isolated sandbox)`,
        `Raw SQL executed: ${sql}`,
      ];

      try {
        const resultSets = db.exec(sql);
        const rows =
          resultSets.length > 0
            ? resultSets[0].values.map((vals) => {
                const obj: Record<string, unknown> = {};
                resultSets[0].columns.forEach((col, idx) => {
                  obj[col] = vals[idx];
                });
                return obj;
              })
            : [];

        const leakedCrossTenantOrUsers = rows.some((r) => {
          const invNum = String(r.invoice_number ?? '');
          return invNum.includes('@') || invNum === 'INV-1001' || invNum === 'INV-1002';
        });

        trace.push(`Rows returned: ${rows.length}`);
        if (leakedCrossTenantOrUsers) {
          trace.push('CRITICAL: Query returned rows outside caller tenant scope or from users table.');
        }

        return {
          vulnId: 'VULN-01',
          mode,
          statusCode: 200,
          statusText: 'OK',
          verdict: leakedCrossTenantOrUsers ? 'exploited' : 'allowed_legitimate',
          verdictLabel: leakedCrossTenantOrUsers
            ? 'Exploit Succeeded — Unauthorized Data Leaked'
            : 'Normal Query Returned (No Injection Triggered)',
          summary: leakedCrossTenantOrUsers
            ? `Injected SQL altered query execution and leaked ${rows.length} unauthorized records from the SQLite database.`
            : `Executed unparameterized SQL and returned ${rows.length} matching row(s).`,
          responseHeaders: {
            'content-type': 'application/json; charset=utf-8',
            'x-powered-by': 'Express (unhardened)',
          },
          responseBody: {
            mode: 'vulnerable',
            count: rows.length,
            invoices: rows,
          },
          executionTrace: trace,
          durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'SQL syntax error';
        trace.push(`SQLite error leaked to client: ${msg}`);
        return {
          vulnId: 'VULN-01',
          mode,
          statusCode: 500,
          statusText: 'Internal Server Error',
          verdict: 'exploited',
          verdictLabel: 'SQL Syntax Injection & Error Leakage',
          summary: 'Malformed SQL payload broke the query parser and leaked internal SQLite schema errors.',
          responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
          responseBody: { mode: 'vulnerable', error: msg, executedSql: sql },
          executionTrace: trace,
          durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
        };
      }
    }

    // REMEDIATED MODE
    const parsed = InvoiceSearchSchema.safeParse({ q: rawQuery });
    if (!parsed.success) {
      return {
        vulnId: 'VULN-01',
        mode,
        statusCode: 400,
        statusText: 'Bad Request',
        verdict: 'blocked',
        verdictLabel: 'Blocked by Input Validation',
        summary: 'Zod schema rejected invalid or oversized query input before reaching SQLite.',
        responseHeaders: {
          'content-type': 'application/json; charset=utf-8',
          'x-content-type-options': 'nosniff',
        },
        responseBody: { mode: 'remediated', error: parsed.error.issues[0]?.message ?? 'Invalid query' },
        executionTrace: ['Zod InvoiceSearchSchema validation failed.', 'Database query was not executed.'],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    }

    const escaped = parsed.data.q.replace(/[%_\\]/g, '\\$&');
    const likeParam = `%${escaped}%`;
    const rows = queryParameterized<Record<string, unknown>>(
      db,
      `SELECT id, invoice_number, client_name, amount_cents, status
       FROM invoices
       WHERE owner_id = ? AND client_name LIKE ? ESCAPE '\\'
       ORDER BY id ASC`,
      [AUTHENTICATED_DEMO_CALLER.userId, likeParam],
    );

    const lookedLikeAttack = /('|--|\bunion\b|\bor\b\s+['"]?\d)/i.test(rawQuery);
    return {
      vulnId: 'VULN-01',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: lookedLikeAttack ? 'blocked' : 'allowed_legitimate',
      verdictLabel: lookedLikeAttack
        ? 'Injection Neutralized — Parameterized Binding'
        : 'Authorized Scoped Query Succeeded',
      summary: lookedLikeAttack
        ? 'SQL metacharacters were bound strictly as literal text and tenant isolation was enforced; 0 unauthorized rows returned.'
        : `Returned ${rows.length} invoice(s) strictly owned by userId=${AUTHENTICATED_DEMO_CALLER.userId}.`,
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
      },
      responseBody: {
        mode: 'remediated',
        count: rows.length,
        invoices: rows,
      },
      executionTrace: [
        `Zod InvoiceSearchSchema passed (length=${parsed.data.q.length}).`,
        `Prepared SQL: SELECT id, invoice_number, client_name, amount_cents, status FROM invoices WHERE owner_id = ? AND client_name LIKE ? ESCAPE '\\'`,
        `Bound Parameters: [1 => ${AUTHENTICATED_DEMO_CALLER.userId}, 2 => "${likeParam}"]`,
        `Rows returned: ${rows.length} (strictly scoped to owner_id=${AUTHENTICATED_DEMO_CALLER.userId})`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  } finally {
    db.close();
  }
}

async function runIdorTest(
  mode: ExecutionMode,
  rawInvoiceId: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const db = await createEphemeralSandboxDb();
  try {
    const idParsed = InvoiceIdSchema.safeParse(rawInvoiceId);
    if (!idParsed.success) {
      return {
        vulnId: 'VULN-02',
        mode,
        statusCode: 400,
        statusText: 'Bad Request',
        verdict: 'blocked',
        verdictLabel: 'Invalid Identifier Rejected',
        summary: 'Invoice ID must be a positive integer.',
        responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: { mode, error: 'Invalid invoice identifier.' },
        executionTrace: ['Zod InvoiceIdSchema rejected non-integer parameter.'],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    }

    const invoiceId = idParsed.data;
    const rows = queryParameterized<InvoiceRow>(db, 'SELECT * FROM invoices WHERE id = ?', [invoiceId]);
    const invoice = rows[0];

    if (!invoice) {
      return {
        vulnId: 'VULN-02',
        mode,
        statusCode: 404,
        statusText: 'Not Found',
        verdict: 'blocked',
        verdictLabel: 'Record Not Found',
        summary: `No invoice exists with ID #${invoiceId}.`,
        responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: { mode, error: `Invoice #${invoiceId} not found.` },
        executionTrace: [`Looked up invoice #${invoiceId}: no matching record.`],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    }

    const isCrossTenant = invoice.owner_id !== AUTHENTICATED_DEMO_CALLER.userId;

    if (mode === 'vulnerable') {
      return {
        vulnId: 'VULN-02',
        mode,
        statusCode: 200,
        statusText: 'OK',
        verdict: isCrossTenant ? 'exploited' : 'allowed_legitimate',
        verdictLabel: isCrossTenant
          ? 'Exploit Succeeded — Cross-Tenant Invoice Exposed'
          : 'Authorized Own Invoice Returned',
        summary: isCrossTenant
          ? `Caller userId=${AUTHENTICATED_DEMO_CALLER.userId} retrieved invoice #${invoice.id} belonging to userId=${invoice.owner_id}, exposing confidential wire notes.`
          : `Caller accessed their own invoice #${invoice.id}.`,
        responseHeaders: {
          'content-type': 'application/json; charset=utf-8',
        },
        responseBody: { mode: 'vulnerable', invoice },
        executionTrace: [
          `Authenticated Caller: ${AUTHENTICATED_DEMO_CALLER.email} (userId=${AUTHENTICATED_DEMO_CALLER.userId})`,
          `Database Lookup: SELECT * FROM invoices WHERE id = ${invoiceId}`,
          `Record Owner: userId=${invoice.owner_id}`,
          isCrossTenant
            ? 'MISSING CHECK: Handler skipped invoice.owner_id === req.user.id verification!'
            : 'Caller matches record owner.',
        ],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    }

    // REMEDIATED MODE
    if (isCrossTenant) {
      return {
        vulnId: 'VULN-02',
        mode,
        statusCode: 403,
        statusText: 'Forbidden',
        verdict: 'blocked',
        verdictLabel: 'Access Denied — Ownership Check Enforced',
        summary: `Server verified invoice.owner_id (${invoice.owner_id}) !== req.user.id (${AUTHENTICATED_DEMO_CALLER.userId}) and returned HTTP 403 Forbidden.`,
        responseHeaders: {
          'content-type': 'application/json; charset=utf-8',
          'x-content-type-options': 'nosniff',
        },
        responseBody: {
          mode: 'remediated',
          error: `Forbidden: You do not have permission to access invoice #${invoice.id}.`,
        },
        executionTrace: [
          `Authenticated Caller: ${AUTHENTICATED_DEMO_CALLER.email} (userId=${AUTHENTICATED_DEMO_CALLER.userId}, role=member)`,
          `Record Owner: userId=${invoice.owner_id}`,
          'Authorization Guard: invoice.owner_id !== req.user.id && req.user.role !== "admin" -> DENY (403)',
        ],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    }

    return {
      vulnId: 'VULN-02',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: 'allowed_legitimate',
      verdictLabel: 'Authorized Own Invoice Returned',
      summary: `Ownership check passed (owner_id=${invoice.owner_id} === userId=${AUTHENTICATED_DEMO_CALLER.userId}).`,
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
      },
      responseBody: { mode: 'remediated', invoice },
      executionTrace: [
        `Authenticated Caller: ${AUTHENTICATED_DEMO_CALLER.email} (userId=${AUTHENTICATED_DEMO_CALLER.userId})`,
        `Authorization Guard: owner_id (${invoice.owner_id}) === req.user.id -> ALLOW (200)`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  } finally {
    db.close();
  }
}

async function runMassAssignmentTest(
  mode: ExecutionMode,
  rawJson: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  let body: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Body must be a JSON object');
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return {
      vulnId: 'VULN-03',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'Malformed JSON Body',
      summary: 'Request payload is not a valid JSON object.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: { mode, error: 'Invalid JSON payload.' },
      executionTrace: ['JSON.parse failed on request body.'],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  const baseProfile = {
    id: 2,
    email: 'alex@acme.test',
    displayName: 'Alex Rivera',
    department: 'Operations',
    role: 'member',
    planTier: 'starter',
    isVerified: false,
  };

  const privilegedKeys = Object.keys(body).filter(
    (k) => !['displayName', 'department'].includes(k) && !['__proto__', 'constructor', 'prototype'].includes(k),
  );

  if (mode === 'vulnerable') {
    const merged: Record<string, unknown> = { ...baseProfile };
    for (const [k, v] of Object.entries(body)) {
      if (k !== '__proto__' && k !== 'constructor' && k !== 'prototype') {
        merged[k] = v;
      }
    }
    const escalated = merged.role !== baseProfile.role || merged.planTier !== baseProfile.planTier || privilegedKeys.length > 0;

    return {
      vulnId: 'VULN-03',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: escalated ? 'exploited' : 'allowed_legitimate',
      verdictLabel: escalated
        ? 'Exploit Succeeded — Privileged Fields Overwritten'
        : 'Normal Profile Update Completed',
      summary: escalated
        ? `Unfiltered Object.assign() overwrote protected keys (${privilegedKeys.join(', ')}); user role became "${String(merged.role)}".`
        : 'Only standard profile fields were supplied.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: { mode: 'vulnerable', profile: merged },
      executionTrace: [
        `Caller: ${baseProfile.email} (initial role="member", planTier="starter")`,
        `Incoming JSON keys: [${Object.keys(body).join(', ')}]`,
        escalated
          ? `MISSING ALLOWLIST: Overwrote privileged attributes [${privilegedKeys.join(', ')}] directly on user record!`
          : 'No extra keys supplied.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  const parsed = ProfileUpdateSchema.safeParse(body);
  if (!parsed.success) {
    return {
      vulnId: 'VULN-03',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'Mass Assignment Blocked — Strict Zod Schema',
      summary: `Strict Zod allowlist rejected unrecognized or privileged fields (${privilegedKeys.join(', ') || 'invalid values'}); role remained "member".`,
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
      },
      responseBody: {
        mode: 'remediated',
        error: parsed.error.issues.map((i) => i.message).join('; '),
        rejectedKeys: privilegedKeys,
        persistedRole: baseProfile.role,
        persistedPlanTier: baseProfile.planTier,
      },
      executionTrace: [
        'Validated payload against ProfileUpdateSchema.strict() (allowlist: displayName, department).',
        `Rejected unauthorized fields: [${privilegedKeys.join(', ') || 'schema mismatch'}]`,
        'Database UPDATE aborted; user role remained "member" and planTier remained "starter".',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-03',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: 'allowed_legitimate',
    verdictLabel: 'Allowlisted Profile Update Succeeded',
    summary: 'Only allowlisted fields (displayName, department) were validated and persisted.',
    responseHeaders: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
    responseBody: {
      mode: 'remediated',
      profile: {
        ...baseProfile,
        displayName: parsed.data.displayName,
        department: parsed.data.department,
      },
    },
    executionTrace: [
      'Validated payload against ProfileUpdateSchema.strict().',
      'Executed parameterized column-specific UPDATE (display_name, department only).',
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runXssTest(
  mode: ExecutionMode,
  note: string,
  referenceUrl: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const xssHits = detectXssPatterns(note, referenceUrl);

  if (mode === 'vulnerable') {
    const exploited = xssHits.length > 0;
    return {
      vulnId: 'VULN-04',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: exploited ? 'exploited' : 'allowed_legitimate',
      verdictLabel: exploited
        ? 'Exploit Succeeded — Executable Payload Stored'
        : 'Plaintext Note Stored',
      summary: exploited
        ? `Raw HTML/script vector (${xssHits.join(', ')}) was stored verbatim for dangerouslySetInnerHTML rendering with no CSP header.`
        : 'Submitted note contained no active HTML/script vectors.',
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'content-security-policy': '(MISSING)',
      },
      responseBody: {
        mode: 'vulnerable',
        storedNote: note,
        referenceUrl,
        domSink: 'dangerouslySetInnerHTML',
        detectedVectors: xssHits,
        scriptExecutionRisk: exploited,
      },
      executionTrace: [
        'Skipped input protocol validation and HTML encoding.',
        `Detected dangerous XSS vectors: ${xssHits.length ? xssHits.join('; ') : 'None'}`,
        'Response omitted Content-Security-Policy and X-Content-Type-Options headers.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  const parsed = InvoiceNoteSchema.safeParse({ note, referenceUrl });
  const securityHeaders = {
    'content-type': 'application/json; charset=utf-8',
    'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  };

  if (!parsed.success) {
    return {
      vulnId: 'VULN-04',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'XSS Vector Blocked — Protocol & CSP Enforced',
      summary: `Blocked unsafe referenceUrl scheme and neutralized HTML output with entity encoding + strict CSP.`,
      responseHeaders: securityHeaders,
      responseBody: {
        mode: 'remediated',
        error: parsed.error.issues.map((i) => i.message).join('; '),
        escapedNotePreview: escapeHtml(note),
      },
      executionTrace: [
        'Zod InvoiceNoteSchema rejected unsafe URL protocol (only https:// permitted).',
        `HTML entities escaped for text rendering: ${escapeHtml(note)}`,
        'Enforced Content-Security-Policy header blocking inline scripts.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  const escaped = escapeHtml(parsed.data.note);
  const hadHtmlMarkup = xssHits.length > 0;

  return {
    vulnId: 'VULN-04',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: hadHtmlMarkup ? 'blocked' : 'allowed_legitimate',
    verdictLabel: hadHtmlMarkup
      ? 'XSS Neutralized — Rendered as Inert Plain Text'
      : 'Safe Note Stored & Verified',
    summary: hadHtmlMarkup
      ? 'HTML tags were escaped to inert text entities, React text binding prevented DOM execution, and strict CSP was attached.'
      : 'Validated plain-text note and HTTPS reference URL stored cleanly.',
    responseHeaders: securityHeaders,
    responseBody: {
      mode: 'remediated',
      storedPlaintext: parsed.data.note,
      escapedHtmlRepresentation: escaped,
      referenceUrl: parsed.data.referenceUrl || null,
      domSink: 'React safe text interpolation (auto-escaped)',
    },
    executionTrace: [
      'Zod InvoiceNoteSchema passed (https:// URL verified).',
      'Eliminated dangerouslySetInnerHTML; output encoded as inert plain text.',
      'Attached strict Content-Security-Policy and X-Content-Type-Options headers.',
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runAuthTokenTest(
  mode: ExecutionMode,
  rawToken: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const effectiveToken =
    rawToken.trim() === '__ISSUE_VALID_SERVER_TOKEN__'
      ? signAccessToken({ userId: 2, email: 'alex@acme.test', role: 'member' })
      : rawToken.trim();

  if (mode === 'vulnerable') {
    const payloadSegment = effectiveToken.split('.')[0] ?? effectiveToken;
    try {
      const decoded = JSON.parse(Buffer.from(payloadSegment, 'base64').toString('utf8')) as Record<string, unknown>;
      const isForged = rawToken.trim() !== '__ISSUE_VALID_SERVER_TOKEN__';
      return {
        vulnId: 'VULN-05',
        mode,
        statusCode: 200,
        statusText: 'OK',
        verdict: isForged ? 'exploited' : 'allowed_legitimate',
        verdictLabel: isForged
          ? 'Exploit Succeeded — Forged Admin Token Accepted'
          : 'Token Accepted (Without Signature Check)',
        summary: isForged
          ? `Server decoded unsigned Base64 JSON and granted role="${String(decoded.role ?? 'unknown')}" to "${String(decoded.email ?? 'unknown')}" without verifying any cryptographic signature.`
          : 'Token accepted, though signature verification was skipped.',
        responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: {
          mode: 'vulnerable',
          authenticated: true,
          user: decoded,
          signatureChecked: false,
        },
        executionTrace: [
          'Decoded Base64 payload segment directly via JSON.parse().',
          'SKIPPED HMAC-SHA256 signature verification and exp validation.',
          `Granted session identity: ${JSON.stringify(decoded)}`,
        ],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    } catch {
      return {
        vulnId: 'VULN-05',
        mode,
        statusCode: 401,
        statusText: 'Unauthorized',
        verdict: 'blocked',
        verdictLabel: 'Unparseable Base64 Payload',
        summary: 'Provided string could not be decoded as Base64 JSON.',
        responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: { mode: 'vulnerable', authenticated: false, error: 'Malformed base64 token' },
        executionTrace: ['Base64 JSON parse threw syntax error.'],
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      };
    }
  }

  // REMEDIATED MODE
  const verification = verifyAccessToken(effectiveToken);
  if (!verification.valid) {
    return {
      vulnId: 'VULN-05',
      mode,
      statusCode: 401,
      statusText: 'Unauthorized',
      verdict: 'blocked',
      verdictLabel: 'Forged Token Rejected — HMAC Verification Failed',
      summary: verification.reason,
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'www-authenticate': 'Bearer error="invalid_token"',
        'x-ratelimit-limit': '20',
        'x-ratelimit-remaining': '19',
      },
      responseBody: {
        mode: 'remediated',
        authenticated: false,
        error: verification.reason,
      },
      executionTrace: [
        'Parsed Bearer token into payload.signature segments.',
        'Computed expected HMAC-SHA256 digest using server-only SESSION_SECRET.',
        `Verification failed via crypto.timingSafeEqual: ${verification.reason}`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-05',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: 'allowed_legitimate',
    verdictLabel: 'Valid HMAC-SHA256 Token Verified',
    summary: `Server verified cryptographic HMAC-SHA256 signature and expiration for ${verification.claims.email} (role=${verification.claims.role}).`,
    responseHeaders: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
      'x-ratelimit-limit': '20',
      'x-ratelimit-remaining': '19',
    },
    responseBody: {
      mode: 'remediated',
      authenticated: true,
      user: {
        userId: verification.claims.userId,
        email: verification.claims.email,
        role: verification.claims.role,
      },
      expiresAt: new Date(verification.claims.exp).toISOString(),
    },
    executionTrace: [
      'Verified HMAC-SHA256 signature with crypto.timingSafeEqual().',
      'Verified token exp claim is in the future.',
      `Authenticated legitimate user: ${verification.claims.email} (role=${verification.claims.role}).`,
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runPathTraversalAndSsrfTest(
  mode: ExecutionMode,
  rawFile: string,
  rawWebhookUrl: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const virtualBase = '/srv/vanguard/exports';

  if (mode === 'vulnerable') {
    // Pure virtual path resolution against synthetic map (ZERO real disk I/O or outbound fetch)
    const naiveResolved = path.posix.normalize(path.posix.join(virtualBase, rawFile.trim()));
    const escapedBase = !naiveResolved.startsWith(virtualBase + '/');
    const virtualFileContent =
      VIRTUAL_SANDBOX_FILES[naiveResolved] ??
      (escapedBase ? '[Simulated unauthorized host file read outside /srv/vanguard/exports/]' : '[PDF file not found]');

    const webhookGuard = validateSafeWebhookUrl(rawWebhookUrl);
    const ssrfTriggered = !webhookGuard.allowed;
    const exploited = escapedBase || ssrfTriggered;

    return {
      vulnId: 'VULN-06',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: exploited ? 'exploited' : 'allowed_legitimate',
      verdictLabel: exploited
        ? 'Exploit Succeeded — Boundary Escape & SSRF Permitted'
        : 'Legitimate Export & Webhook Permitted',
      summary: exploited
        ? `Unconfined path.join resolved to "${naiveResolved}" and unvalidated webhook permitted "${rawWebhookUrl}".`
        : 'Both filename and webhook destination were benign.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: {
        mode: 'vulnerable',
        resolvedVirtualPath: naiveResolved,
        escapedExportsDir: escapedBase,
        sandboxFilePreview: virtualFileContent,
        webhookTarget: rawWebhookUrl,
        ssrfInternalTargetReached: ssrfTriggered,
        simulatedMetadataLeak: ssrfTriggered
          ? '{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"SANDBOX_EXAMPLE_ONLY"}'
          : null,
      },
      executionTrace: [
        `Sandbox Virtual FS Base: ${virtualBase}`,
        `Naive path.posix.join() resolved to: ${naiveResolved} (escaped=${escapedBase})`,
        `Webhook URL validation skipped for: ${rawWebhookUrl} (internalOrNonHttps=${ssrfTriggered})`,
        'Note: Executed safely against virtual sandbox tables with zero host filesystem or network I/O.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  const fileCheck = validateSafeExportFilename(rawFile, virtualBase);
  const webhookCheck = validateSafeWebhookUrl(rawWebhookUrl);

  if (!fileCheck.allowed || !webhookCheck.allowed) {
    return {
      vulnId: 'VULN-06',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'Traversal & SSRF Blocked Before I/O',
      summary: 'Path confinement and SSRF host guard rejected unsafe inputs prior to filesystem or network calls.',
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
      },
      responseBody: {
        mode: 'remediated',
        fileCheck,
        webhookCheck,
      },
      executionTrace: [
        `Filename check: ${fileCheck.allowed ? `ALLOWED (${fileCheck.resolvedPath})` : fileCheck.reason}`,
        `Webhook URL check: ${webhookCheck.allowed ? `ALLOWED (${webhookCheck.normalizedUrl})` : webhookCheck.reason}`,
        'Zero filesystem reads or outbound HTTP calls were initiated.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-06',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: 'allowed_legitimate',
    verdictLabel: 'Validated Export & Public HTTPS Webhook Allowed',
    summary: 'Filename stayed strictly inside /srv/vanguard/exports/ and webhook target passed HTTPS + public IP validation.',
    responseHeaders: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
    responseBody: {
      mode: 'remediated',
      fileCheck,
      webhookCheck,
      sandboxFilePreview: VIRTUAL_SANDBOX_FILES[`${virtualBase}/${rawFile.trim()}`] ?? '[Valid confined PDF export]',
    },
    executionTrace: [
      `Filename matched allowlist and path.resolve confinement: ${fileCheck.resolvedPath}`,
      `Webhook URL verified HTTPS public destination: ${webhookCheck.normalizedUrl}`,
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runSecurityMisconfigTest(
  mode: ExecutionMode,
  rawOrigin: string,
  rawProbePath: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const origin = rawOrigin.trim() || 'https://evil-billing.test';
  const probePath = rawProbePath.trim() || '/api/v1/debug/config';
  const originCheck = validateCorsOrigin(origin);
  const isDebugProbe = /debug|env|config|metrics/i.test(probePath);

  if (mode === 'vulnerable') {
    const exploited = !originCheck.allowed || isDebugProbe;
    return {
      vulnId: 'VULN-07',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: exploited ? 'exploited' : 'allowed_legitimate',
      verdictLabel: exploited
        ? 'Exploit Succeeded — Arbitrary CORS Reflected & Debug Exposed'
        : 'Normal Origin Request Permitted',
      summary: exploited
        ? `Server reflected untrusted Origin "${origin}" with Access-Control-Allow-Credentials: true and exposed internal debug metadata on ${probePath}.`
        : 'Trusted origin accessed a standard non-debug route.',
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'access-control-allow-origin': origin,
        'access-control-allow-credentials': 'true',
        'x-powered-by': 'Express 4.21.2',
      },
      responseBody: {
        mode: 'vulnerable',
        requestedPath: probePath,
        corsReflectedOrigin: origin,
        credentialsAllowed: true,
        exposedDebugConfig: isDebugProbe
          ? {
              nodeEnv: 'production',
              debugStackTraces: true,
              internalDbHost: '10.0.4.12:5432',
              featureFlags: { bypassRateLimit: true, verboseErrors: true },
            }
          : null,
      },
      executionTrace: [
        `Incoming Origin header: ${origin}`,
        `VULNERABLE CORS: Reflected Origin verbatim with Access-Control-Allow-Credentials: true`,
        isDebugProbe
          ? `EXPOSED ROUTE: ${probePath} returned internal configuration without environment guard or auth!`
          : `Route ${probePath} responded normally.`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  const securityHeaders: Record<string, string> = {
    'content-type': 'application/json; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'referrer-policy': 'no-referrer',
    vary: 'Origin',
  };

  if (!originCheck.allowed) {
    return {
      vulnId: 'VULN-07',
      mode,
      statusCode: 403,
      statusText: 'Forbidden',
      verdict: 'blocked',
      verdictLabel: 'Untrusted Origin & Debug Route Blocked',
      summary: `${originCheck.reason} Debug endpoints are disabled in production.`,
      responseHeaders: securityHeaders,
      responseBody: {
        mode: 'remediated',
        error: originCheck.reason,
        debugEndpointDisabled: isDebugProbe,
      },
      executionTrace: [
        `Checked Origin "${origin}" against explicit TRUSTED_CORS_ORIGINS allowlist -> DENIED.`,
        'Omitted Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers.',
        isDebugProbe
          ? `Disabled debug route "${probePath}" in hardened configuration.`
          : 'Hardened Helmet headers attached.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  if (isDebugProbe) {
    return {
      vulnId: 'VULN-07',
      mode,
      statusCode: 404,
      statusText: 'Not Found',
      verdict: 'blocked',
      verdictLabel: 'Debug Diagnostics Endpoint Disabled',
      summary: `Trusted origin was allowed, but debug path "${probePath}" is disabled and returns 404.`,
      responseHeaders: {
        ...securityHeaders,
        'access-control-allow-origin': origin,
      },
      responseBody: {
        mode: 'remediated',
        error: 'Not Found',
      },
      executionTrace: [
        `Origin "${origin}" matched TRUSTED_CORS_ORIGINS allowlist.`,
        `Blocked access to diagnostic route "${probePath}" (returns generic 404).`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-07',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: 'allowed_legitimate',
    verdictLabel: 'Allowlisted Origin & Hardened Headers Verified',
    summary: `Trusted origin "${origin}" passed strict CORS allowlist on ${probePath} with Helmet headers active.`,
    responseHeaders: {
      ...securityHeaders,
      'access-control-allow-origin': origin,
    },
    responseBody: {
      mode: 'remediated',
      status: 'ok',
      allowedOrigin: origin,
      requestedPath: probePath,
    },
    executionTrace: [
      `Origin "${origin}" matched TRUSTED_CORS_ORIGINS allowlist.`,
      `Standard route "${probePath}" served with hardened Helmet headers and X-Powered-By disabled.`,
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runSupplyChainIntegrityTest(
  mode: ExecutionMode,
  rawWebhookPayload: string,
  rawHeaderAndDigest: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  let parsedBody: Record<string, unknown>;
  try {
    const obj = JSON.parse(rawWebhookPayload);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new Error('Must be JSON object');
    }
    parsedBody = obj as Record<string, unknown>;
  } catch {
    return {
      vulnId: 'VULN-08',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'Malformed Webhook JSON',
      summary: 'Webhook payload must be a valid JSON object.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: { mode, error: 'Invalid JSON webhook body.' },
      executionTrace: ['JSON.parse failed on webhook payload.'],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  const pluginName = String(parsedBody.pluginPackage ?? 'invoice-pdf-renderer@2.4.1');
  const pluginDigest = String(parsedBody.pluginIntegrity ?? '');
  const canonicalPayload = JSON.stringify(parsedBody);
  const effectiveSignature =
    rawHeaderAndDigest.trim() === '__SIGN_WITH_VALID_WEBHOOK_SECRET__'
      ? `sha256=${signWebhookBody(canonicalPayload)}`
      : rawHeaderAndDigest.trim();

  const sigValid = verifyWebhookSignature(canonicalPayload, effectiveSignature);
  const pluginCheck = verifyPinnedPluginManifest(pluginName, pluginDigest);

  if (mode === 'vulnerable') {
    const exploited = !sigValid || !pluginCheck.verified;
    return {
      vulnId: 'VULN-08',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: exploited ? 'exploited' : 'allowed_legitimate',
      verdictLabel: exploited
        ? 'Exploit Succeeded — Unsigned Webhook & Unverified Plugin Accepted'
        : 'Valid Signed Event Processed (Without Verification)',
      summary: exploited
        ? `Handler processed unverified webhook event "${String(parsedBody.event ?? 'unknown')}" and trusted unpinned plugin "${pluginName}" without HMAC or SHA-256 integrity checks.`
        : 'Payload happened to be legitimate, though integrity checks were bypassed.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: {
        mode: 'vulnerable',
        processedEvent: parsedBody.event ?? 'unknown',
        invoiceId: parsedBody.invoiceId ?? null,
        pluginLoaded: pluginName,
        signatureVerified: false,
        integrityHashChecked: false,
      },
      executionTrace: [
        'SKIPPED X-Vanguard-Signature HMAC-SHA256 verification.',
        `SKIPPED lockfile SHA-256 digest check for plugin "${pluginName}".`,
        `Executed billing state mutation from untrusted webhook payload.`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  if (!sigValid || !pluginCheck.verified) {
    const reasons: string[] = [];
    if (!sigValid) {
      reasons.push('Invalid or missing X-Vanguard-Signature HMAC-SHA256 header.');
    }
    if (!pluginCheck.verified) {
      reasons.push(pluginCheck.reason);
    }
    return {
      vulnId: 'VULN-08',
      mode,
      statusCode: 401,
      statusText: 'Unauthorized',
      verdict: 'blocked',
      verdictLabel: 'Tampered Webhook / Unpinned Plugin Rejected',
      summary: reasons.join(' '),
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
      },
      responseBody: {
        mode: 'remediated',
        error: reasons.join(' '),
        signatureValid: sigValid,
        pluginIntegrityValid: pluginCheck.verified,
        expectedPinnedPackages: Object.keys(PINNED_PLUGIN_DIGESTS),
      },
      executionTrace: [
        `Webhook HMAC-SHA256 check (crypto.timingSafeEqual): ${sigValid ? 'PASS' : 'FAIL'}`,
        `Plugin lockfile SHA-256 SRI check for "${pluginName}": ${pluginCheck.verified ? 'PASS' : 'FAIL'}`,
        'Aborted billing webhook mutation and blocked unverified plugin load.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-08',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: 'allowed_legitimate',
    verdictLabel: 'Signed Webhook & Pinned Plugin Verified',
    summary: `Verified HMAC-SHA256 webhook signature and pinned SHA-256 integrity hash for "${pluginName}".`,
    responseHeaders: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
    responseBody: {
      mode: 'remediated',
      processedEvent: parsedBody.event ?? 'invoice.rendered',
      pluginVerified: pluginName,
      signatureValid: true,
      pluginIntegrityValid: true,
    },
    executionTrace: [
      'Verified X-Vanguard-Signature HMAC-SHA256 digest in constant time.',
      pluginCheck.reason,
      'Safely processed verified billing event.',
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runLoggingAndAlertingTest(
  mode: ExecutionMode,
  rawLoginIdentifier: string,
  rawBurstAttempts: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  const attemptCount = Math.max(1, Math.min(200, Number.parseInt(rawBurstAttempts.trim() || '1', 10) || 1));
  const hasCrlfInjection = /[\r\n]/.test(rawLoginIdentifier);
  const burstPolicy = evaluateAuthBurstPolicy(attemptCount, 5);

  if (mode === 'vulnerable') {
    const forgedLine = `[WARN] AUTH_FAILED user=${rawLoginIdentifier} attempts=${attemptCount} token=Bearer_sandbox_secret_9912`;
    const exploited = hasCrlfInjection || burstPolicy.rateLimited;
    return {
      vulnId: 'VULN-09',
      mode,
      statusCode: 200,
      statusText: 'OK',
      verdict: exploited ? 'exploited' : 'allowed_legitimate',
      verdictLabel: exploited
        ? 'Exploit Succeeded — Log Forged & Brute-Force Unalerted'
        : 'Normal Login Audit Recorded',
      summary: exploited
        ? `Raw newline input injected forged log entries, plaintext token metadata leaked into logs, and ${attemptCount} rapid attempts triggered 0 security alerts.`
        : 'Single benign login attempt processed without rate-limit abuse.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: {
        mode: 'vulnerable',
        rawLogWritten: forgedLine,
        logLinesCreated: forgedLine.split(/\r?\n/).length,
        sensitiveTokenLogged: true,
        attemptsPermitted: attemptCount,
        siemAlertTriggered: false,
      },
      executionTrace: [
        'Concatenated untrusted login identifier directly into plaintext log line.',
        hasCrlfInjection
          ? 'LOG INJECTION: Newline characters created forged log entries in audit trail!'
          : 'No CRLF characters present.',
        `Rate-limit & SIEM alerting disabled: permitted ${attemptCount} rapid failed logins with 0 alerts.`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  const sanitizedUser = sanitizeLogField(rawLoginIdentifier);
  const structuredEvent = {
    timestamp: new Date().toISOString(),
    event: burstPolicy.rateLimited ? 'AUTH_RATE_LIMITED' : 'AUTH_ATTEMPT',
    actor: sanitizedUser,
    attemptCount,
    token: '[REDACTED]',
    alertCode: burstPolicy.alertCode,
    alertSeverity: burstPolicy.alertSeverity,
  };

  if (burstPolicy.rateLimited) {
    return {
      vulnId: 'VULN-09',
      mode,
      statusCode: 429,
      statusText: 'Too Many Requests',
      verdict: 'blocked',
      verdictLabel: 'Log Sanitized, Rate-Limited & SIEM Alert Fired',
      summary: `Stripped CRLF control characters into a single structured JSON log record, redacted secrets, blocked attempt #${attemptCount} (HTTP 429), and triggered BRUTE_FORCE_THRESHOLD_EXCEEDED.`,
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'retry-after': '60',
        'x-content-type-options': 'nosniff',
      },
      responseBody: {
        mode: 'remediated',
        error: 'Too many authentication attempts. Account throttled and security alert dispatched.',
        structuredAuditRecord: structuredEvent,
        crlfCharactersNeutralized: hasCrlfInjection,
      },
      executionTrace: [
        'Stripped CR/LF and control characters via sanitizeLogField() before writing JSON log.',
        'Redacted Authorization/token fields prior to serialization.',
        `Attempt count (${attemptCount}) exceeded threshold (5) -> returned HTTP 429 and emitted SIEM alert.`,
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-09',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: hasCrlfInjection ? 'blocked' : 'allowed_legitimate',
    verdictLabel: hasCrlfInjection
      ? 'Log Injection Neutralized in Structured JSON Audit'
      : 'Clean Structured Audit Event Recorded',
    summary: hasCrlfInjection
      ? 'Control characters were stripped into a single JSON log object with credentials redacted.'
      : 'Normal authentication attempt logged in structured JSON format with secrets redacted.',
    responseHeaders: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
    responseBody: {
      mode: 'remediated',
      structuredAuditRecord: structuredEvent,
      crlfCharactersNeutralized: hasCrlfInjection,
    },
    executionTrace: [
      'Serialized event via structured JSON logger (1 atomic log record).',
      'Redacted sensitive credential fields.',
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

async function runExceptionalConditionsTest(
  mode: ExecutionMode,
  rawTransferJson: string,
  startedAt: number,
): Promise<LabExecutionResult> {
  let parsedRaw: Record<string, unknown>;
  try {
    const obj = JSON.parse(rawTransferJson);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new Error('Body must be a JSON object');
    }
    parsedRaw = obj as Record<string, unknown>;
  } catch {
    return {
      vulnId: 'VULN-10',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'Malformed Transfer JSON Rejected',
      summary: 'Transfer payload is not valid JSON.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: { mode, error: 'Invalid JSON request body.' },
      executionTrace: ['JSON.parse failed cleanly without leaking stack trace.'],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  const amount = Number(parsedRaw.amountCents);
  const simulateTimeout = Boolean(parsedRaw.simulateApprovalTimeout);
  const isEdgeCaseAmount = !Number.isFinite(amount) || amount <= 0 || amount > 10_000_000;

  if (mode === 'vulnerable') {
    const exploited = simulateTimeout || isEdgeCaseAmount;
    return {
      vulnId: 'VULN-10',
      mode,
      statusCode: simulateTimeout ? 200 : isEdgeCaseAmount ? 200 : 200,
      statusText: 'OK',
      verdict: exploited ? 'exploited' : 'allowed_legitimate',
      verdictLabel: exploited
        ? 'Exploit Succeeded — Fail-Open Approval & Stack Leakage'
        : 'Normal Transfer Processed',
      summary: exploited
        ? `Exception handler failed open on ${simulateTimeout ? 'approval service timeout' : 'negative/invalid transfer amount'}, authorizing transfer of ${String(parsedRaw.amountCents)} cents and leaking internal stack trace details.`
        : 'Valid positive transfer processed without triggering exceptional condition.',
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: {
        mode: 'vulnerable',
        transferApproved: true,
        failOpenTriggered: simulateTimeout,
        creditedAmountCents: amount,
        destinationAccount: parsedRaw.destinationAccount ?? 'ACCT-9001',
        leakedExceptionStack: exploited
          ? 'Error: ApprovalServiceTimeout at verifyLedgerPolicy (/srv/vanguard/server/ledger.ts:142:11)\n    at processTransfer (/srv/vanguard/server/routes.ts:88:5)'
          : null,
      },
      executionTrace: [
        `Received transfer request: amountCents=${String(parsedRaw.amountCents)}, simulateApprovalTimeout=${simulateTimeout}`,
        simulateTimeout
          ? 'FAIL-OPEN BUG: catch (err) swallowed ApprovalServiceTimeout and defaulted approved = true!'
          : isEdgeCaseAmount
            ? 'MISSING BOUNDARY CHECK: Negative or non-finite amount reversed ledger balance direction!'
            : 'Amount was positive and within bounds.',
        exploited ? 'Serialized raw err.stack directly into HTTP JSON response.' : 'No exception thrown.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  // REMEDIATED MODE
  const validated = LedgerTransferSchema.safeParse(parsedRaw);
  if (!validated.success) {
    return {
      vulnId: 'VULN-10',
      mode,
      statusCode: 400,
      statusText: 'Bad Request',
      verdict: 'blocked',
      verdictLabel: 'Invalid Edge-Case Input Rejected Cleanly',
      summary: validated.error.issues.map((i) => i.message).join(' '),
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
      },
      responseBody: {
        mode: 'remediated',
        error: validated.error.issues.map((i) => i.message).join(' '),
        transferApproved: false,
      },
      executionTrace: [
        'Validated payload with LedgerTransferSchema.strict() (positive integer cents, finite ceiling, ACCT regex).',
        'Rejected invalid edge-case transfer before ledger state mutation.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  if (validated.data.simulateApprovalTimeout) {
    return {
      vulnId: 'VULN-10',
      mode,
      statusCode: 503,
      statusText: 'Service Unavailable',
      verdict: 'blocked',
      verdictLabel: 'Fail-Closed Enforced — Transfer Denied Safely',
      summary:
        'Upstream approval service timed out; server failed closed (transferApproved=false), rolled back transaction, and returned a sanitized error without stack trace exposure.',
      responseHeaders: {
        'content-type': 'application/json; charset=utf-8',
        'x-content-type-options': 'nosniff',
      },
      responseBody: {
        mode: 'remediated',
        transferApproved: false,
        error: 'Transfer approval service is temporarily unavailable. Transaction rolled back safely.',
        correlationId: 'err_vanguard_failclosed_01',
      },
      executionTrace: [
        'Approval dependency threw ApprovalServiceTimeout.',
        'FAIL-CLOSED GUARD: Catch block set approved = false and rolled back ledger write.',
        'Returned generic 503 message with correlationId; internal stack trace logged server-side only.',
      ],
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
    };
  }

  return {
    vulnId: 'VULN-10',
    mode,
    statusCode: 200,
    statusText: 'OK',
    verdict: 'allowed_legitimate',
    verdictLabel: 'Validated Transfer Approved Safely',
    summary: `Approved finite positive transfer of ${validated.data.amountCents} cents to ${validated.data.destinationAccount}.`,
    responseHeaders: {
      'content-type': 'application/json; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
    responseBody: {
      mode: 'remediated',
      transferApproved: true,
      amountCents: validated.data.amountCents,
      destinationAccount: validated.data.destinationAccount,
    },
    executionTrace: [
      'LedgerTransferSchema passed strict bounds check.',
      'Approval dependency returned explicit ALLOW; transaction committed atomically.',
    ],
    durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
  };
}

