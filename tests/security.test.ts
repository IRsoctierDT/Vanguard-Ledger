import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  escapeHtml,
  hashPassword,
  signAccessToken,
  validateSafeExportFilename,
  validateSafeWebhookUrl,
  verifyAccessToken,
  verifyPassword,
} from '../server/security';

describe('escapeHtml', () => {
  it('encodes every HTML metacharacter', () => {
    expect(escapeHtml(`<img src=x onerror="alert('1')">&`)).toBe(
      '&lt;img src=x onerror=&quot;alert(&#39;1&#39;)&quot;&gt;&amp;',
    );
  });
});

describe('password hashing', () => {
  it('verifies the correct password and rejects a wrong one', () => {
    const stored = hashPassword('correct horse battery staple');
    expect(stored.startsWith('scrypt$')).toBe(true);
    expect(verifyPassword('correct horse battery staple', stored)).toBe(true);
    expect(verifyPassword('wrong password', stored)).toBe(false);
  });

  it('salts each hash and fails closed on a malformed stored hash', () => {
    expect(hashPassword('same input')).not.toBe(hashPassword('same input'));
    expect(verifyPassword('anything', 'not-a-scrypt-hash')).toBe(false);
  });
});

describe('access tokens', () => {
  const claims = { userId: 7, email: 'analyst@example.test', role: 'member' as const };

  it('round-trips a freshly signed token', () => {
    const result = verifyAccessToken(`Bearer ${signAccessToken(claims)}`);
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.claims.userId).toBe(7);
      expect(result.claims.role).toBe('member');
    }
  });

  it('rejects a payload swapped under the original signature', () => {
    const [, signature] = signAccessToken(claims).split('.');
    const forgedPayload = Buffer.from(
      JSON.stringify({ ...claims, role: 'admin', iat: Date.now(), exp: Date.now() + 60_000 }),
      'utf8',
    ).toString('base64url');
    expect(verifyAccessToken(`${forgedPayload}.${signature}`).valid).toBe(false);
  });

  it('rejects expired and unsigned tokens', () => {
    expect(verifyAccessToken(signAccessToken(claims, -1)).valid).toBe(false);
    expect(verifyAccessToken('payload-without-signature').valid).toBe(false);
  });
});

describe('validateSafeExportFilename', () => {
  const baseDir = path.resolve('exports');

  it('allows an allowlisted PDF name inside the base directory', () => {
    const result = validateSafeExportFilename('invoice_2026-04.pdf', baseDir);
    expect(result).toEqual({ allowed: true, resolvedPath: path.join(baseDir, 'invoice_2026-04.pdf') });
  });

  it.each(['../../etc/passwd', '..%2f..%2fetc%2fpasswd.pdf', 'report.pdf/../secret', 'notes.txt', ''])(
    'blocks %j',
    (filename) => {
      expect(validateSafeExportFilename(filename, baseDir).allowed).toBe(false);
    },
  );
});

describe('validateSafeWebhookUrl', () => {
  it('allows a public https destination', () => {
    expect(validateSafeWebhookUrl('https://hooks.example.com/ledger').allowed).toBe(true);
  });

  it.each([
    'http://hooks.example.com/ledger',
    'https://127.0.0.1/admin',
    'https://169.254.169.254/latest/meta-data/',
    'https://10.0.0.5/internal',
    'https://192.168.1.1/',
    'https://localhost:3000/',
    'https://[::1]/',
    'https://user:pass@hooks.example.com/',
    'file:///etc/passwd',
    'not a url',
  ])('blocks %s', (url) => {
    expect(validateSafeWebhookUrl(url).allowed).toBe(false);
  });
});
