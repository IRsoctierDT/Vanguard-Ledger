import crypto from 'node:crypto';
import path from 'node:path';
import { z } from 'zod';

/**
 * Ephemeral in-memory fallback signing secret if SESSION_SECRET is unset.
 * Never hardcoded and never exposed to client bundles.
 */
const EPHEMERAL_FALLBACK_SECRET = crypto.randomBytes(32).toString('hex');

export function getSigningSecret(): string {
  const configured = process.env.SESSION_SECRET?.trim();
  return configured && configured.length >= 16 ? configured : EPHEMERAL_FALLBACK_SECRET;
}

export interface SessionClaims {
  userId: number;
  email: string;
  role: 'owner' | 'member' | 'admin';
  iat: number;
  exp: number;
}

/**
 * Password hashing using Node's memory-hard crypto.scryptSync with a per-user 16-byte salt.
 */
export function hashPassword(plainPassword: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plainPassword, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

/**
 * Constant-time password verification using crypto.timingSafeEqual.
 */
export function verifyPassword(plainPassword: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const [, salt, storedHex] = parts;
  const derived = crypto.scryptSync(plainPassword, salt, 64, { N: 16384, r: 8, p: 1 });
  const storedBuf = Buffer.from(storedHex, 'hex');
  if (derived.length !== storedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, storedBuf);
}

/**
 * Signs an HMAC-SHA256 Bearer token with expiration.
 */
export function signAccessToken(
  claims: Omit<SessionClaims, 'iat' | 'exp'>,
  ttlMs: number = 1000 * 60 * 60,
): string {
  const now = Date.now();
  const fullClaims: SessionClaims = {
    ...claims,
    iat: now,
    exp: now + ttlMs,
  };
  const encodedPayload = Buffer.from(JSON.stringify(fullClaims), 'utf8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', getSigningSecret())
    .update(encodedPayload)
    .digest('base64url');
  return `${encodedPayload}.${signature}`;
}

/**
 * Verifies an HMAC-SHA256 Bearer token in constant time and enforces expiration.
 */
export function verifyAccessToken(rawToken: string): { valid: true; claims: SessionClaims } | { valid: false; reason: string } {
  const token = rawToken.replace(/^Bearer\s+/i, '').trim();
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return {
      valid: false,
      reason: 'Malformed token: missing cryptographic HMAC-SHA256 signature segment.',
    };
  }

  const [encodedPayload, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(encodedPayload)
    .digest('base64url');

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return {
      valid: false,
      reason: 'Invalid or forged Bearer token: cryptographic HMAC-SHA256 signature verification failed.',
    };
  }

  try {
    const decoded = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8')) as SessionClaims;
    if (
      typeof decoded.userId !== 'number' ||
      typeof decoded.email !== 'string' ||
      typeof decoded.role !== 'string' ||
      typeof decoded.exp !== 'number'
    ) {
      return { valid: false, reason: 'Token payload failed schema validation.' };
    }
    if (Date.now() > decoded.exp) {
      return { valid: false, reason: 'Token has expired.' };
    }
    return { valid: true, claims: decoded };
  } catch {
    return { valid: false, reason: 'Token payload is not valid JSON.' };
  }
}

/**
 * Escapes HTML special characters for safe display contexts.
 */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates that a requested filename strictly matches an allowlisted PDF pattern
 * and remains confined inside baseDir using path.resolve + trailing path.sep.
 */
export function validateSafeExportFilename(
  filename: string,
  baseDir: string,
): { allowed: true; resolvedPath: string } | { allowed: false; reason: string } {
  const trimmed = filename.trim();
  if (!/^[a-zA-Z0-9_-]+\.pdf$/.test(trimmed)) {
    return {
      allowed: false,
      reason: 'Blocked: filename must match strict allowlist ^[a-zA-Z0-9_-]+\\.pdf$ (traversal characters denied).',
    };
  }

  const normalizedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(normalizedBase, trimmed);
  if (!resolvedTarget.startsWith(normalizedBase + path.sep)) {
    return {
      allowed: false,
      reason: 'Blocked: resolved path escaped the confined exports directory boundary.',
    };
  }

  return { allowed: true, resolvedPath: resolvedTarget };
}

/**
 * Checks whether a hostname resolves syntactically to loopback, link-local metadata,
 * or RFC 1918 private network address ranges.
 */
function isBlockedInternalHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal' ||
    lower === '::1' ||
    lower === '0:0:0:0:0:0:0:1' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80:')
  ) {
    return true;
  }

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = octets;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 cloud metadata / link-local
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  }

  return false;
}

/**
 * Validates outbound webhook destination URLs against SSRF attack vectors.
 */
export function validateSafeWebhookUrl(
  rawUrl: string,
): { allowed: true; normalizedUrl: string } | { allowed: false; reason: string } {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, reason: 'Blocked: invalid URL syntax.' };
  }

  if (parsed.protocol !== 'https:') {
    return {
      allowed: false,
      reason: `Blocked: protocol "${parsed.protocol}" is forbidden; only https:// destinations are allowed.`,
    };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'Blocked: embedded credentials in URLs are not permitted.' };
  }

  if (isBlockedInternalHost(parsed.hostname)) {
    return {
      allowed: false,
      reason: `Blocked: hostname "${parsed.hostname}" is a loopback, link-local metadata, or private network address.`,
    };
  }

  return { allowed: true, normalizedUrl: parsed.toString() };
}

/**
 * Strict Zod Schemas used by remediated API routes
 */
export const InvoiceSearchSchema = z.object({
  q: z.string().trim().max(80, 'Search query exceeds maximum length of 80 characters.').default(''),
});

export const InvoiceIdSchema = z.coerce.number().int().positive();

export const ProfileUpdateSchema = z
  .object({
    displayName: z.string().trim().min(2).max(60),
    department: z.string().trim().min(2).max(40),
  })
  .strict();

export const SafeHttpsUrlSchema = z
  .string()
  .trim()
  .refine(
    (val) => {
      if (!val) return true;
      try {
        return new URL(val).protocol === 'https:';
      } catch {
        return false;
      }
    },
    { message: 'referenceUrl must use the https:// protocol.' },
  );

export const InvoiceNoteSchema = z.object({
  note: z.string().trim().min(1, 'Note cannot be empty.').max(500, 'Note exceeds 500 characters.'),
  referenceUrl: SafeHttpsUrlSchema.optional().default(''),
});

/**
 * VULN-07 (OWASP A02:2025 Security Misconfiguration / API8):
 * Strict trusted origin allowlist for credentialed CORS responses.
 */
export const TRUSTED_CORS_ORIGINS = new Set<string>([
  'https://app.vanguard-ledger.test',
  'https://admin.vanguard-ledger.test',
]);

export function validateCorsOrigin(origin: string): { allowed: boolean; reason: string } {
  const trimmed = origin.trim();
  if (!trimmed) {
    return { allowed: true, reason: 'Same-origin request without Origin header.' };
  }
  if (TRUSTED_CORS_ORIGINS.has(trimmed)) {
    return { allowed: true, reason: `Origin "${trimmed}" matched explicit CORS allowlist.` };
  }
  return {
    allowed: false,
    reason: `Blocked untrusted Origin "${trimmed}": arbitrary origin reflection with credentials is denied.`,
  };
}

/**
 * VULN-08 (OWASP A03:2025 Supply Chain & A08:2025 Data Integrity / API10):
 * Constant-time HMAC-SHA256 webhook signature verification and pinned SHA-256 plugin digest allowlist.
 */
export const PINNED_PLUGIN_DIGESTS: Record<string, string> = {
  'invoice-pdf-renderer@2.4.1':
    'sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  'tax-ledger-formatter@1.8.0':
    'sha256-4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
};

export function signWebhookBody(rawBody: string): string {
  return crypto.createHmac('sha256', getSigningSecret()).update(rawBody).digest('hex');
}

export function verifyWebhookSignature(rawBody: string, providedSignature: string): boolean {
  const clean = providedSignature.replace(/^sha256=/i, '').trim();
  if (!clean) return false;
  const expected = signWebhookBody(rawBody);
  const providedBuf = Buffer.from(clean, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (providedBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

export function verifyPinnedPluginManifest(
  pkgName: string,
  integrityDigest: string,
): { verified: boolean; reason: string } {
  const expected = PINNED_PLUGIN_DIGESTS[pkgName.trim()];
  if (!expected) {
    return {
      verified: false,
      reason: `Package "${pkgName}" is not present in the pinned production lockfile allowlist.`,
    };
  }
  const providedBuf = Buffer.from(integrityDigest.trim(), 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return {
      verified: false,
      reason: `Integrity mismatch for "${pkgName}": provided SHA-256 digest does not match pinned lockfile hash.`,
    };
  }
  return {
    verified: true,
    reason: `Verified pinned SHA-256 digest for "${pkgName}".`,
  };
}

/**
 * VULN-09 (OWASP A09:2025 Security Logging & Alerting / API4):
 * Sanitizes CRLF/control characters for structured JSON logs and evaluates brute-force alert thresholds.
 */
export function sanitizeLogField(value: string, maxLength = 120): string {
  return value
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}

export function evaluateAuthBurstPolicy(attemptCount: number, threshold = 5): {
  rateLimited: boolean;
  alertSeverity: 'none' | 'high';
  alertCode: string | null;
} {
  if (attemptCount > threshold) {
    return {
      rateLimited: true,
      alertSeverity: 'high',
      alertCode: 'BRUTE_FORCE_THRESHOLD_EXCEEDED',
    };
  }
  return {
    rateLimited: false,
    alertSeverity: 'none',
    alertCode: null,
  };
}

/**
 * VULN-10 (OWASP A10:2025 Mishandling of Exceptional Conditions / API6):
 * Strict positive finite transfer amount validation and fail-closed exception guard.
 */
export const LedgerTransferSchema = z
  .object({
    amountCents: z
      .number()
      .int('Transfer amount must be an integer number of cents.')
      .positive('Transfer amount must be strictly greater than zero.')
      .max(10_000_000, 'Transfer amount exceeds single-transaction ceiling ($100,000.00).'),
    destinationAccount: z
      .string()
      .trim()
      .regex(/^ACCT-[0-9]{4,8}$/, 'Destination account must match ACCT-XXXX format.'),
    simulateApprovalTimeout: z.boolean().optional().default(false),
  })
  .strict();

