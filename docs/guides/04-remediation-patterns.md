# Hardening & Remediation Patterns Walkthrough

This guide maps each vulnerable anti-pattern in `vulnerable-app/routes.vulnerable.ts` to its production-grade fix in `server/security.ts` and `server/labEngine.ts`.

---

## 1. Parameterized Queries (`VULN-01`)

- **Broken:** Interpolating `req.query.q` directly into a SQL `LIKE` clause lets attackers terminate the string literal and inject `OR 1=1`.
- **Fixed:** Use prepared statements with positional `?` placeholders (`stmt.bind([...])`) so user input is always bound as inert data, never parsed as SQL grammar.

## 2. Compound Tenant Ownership Enforcement (`VULN-02`)

- **Broken:** Querying `SELECT * FROM invoices WHERE id = ?` trusts client-supplied identifiers without verifying tenant ownership.
- **Fixed:** Derive `tenantId` exclusively from the verified server-side session token and bind `WHERE id = ? AND tenant_id = ?`, returning `403 Forbidden` / `404` for cross-tenant probes.

## 3. Strict Schema Allowlisting with Zod (`VULN-03`)

- **Broken:** Spreading `...req.body` directly into a user update allows attackers to inject privileged columns (`role: "admin"`, `creditLimit: 999999`).
- **Fixed:** Validate inputs through `ProfileUpdateSchema.strict()` so only explicitly permitted fields (`displayName`, `notificationEmail`, `timezone`) pass and unexpected keys are rejected with `400 Bad Request`.

## 4. Context-Aware Output Encoding & Strict CSP (`VULN-04`)

- **Broken:** Storing raw HTML/script payloads and rendering them via unsafe HTML sinks enables session exfiltration across tenant users.
- **Fixed:** Strip active markup on ingress, encode HTML entities when outputting in document contexts, render plain text safely via React bindings, and ship a restrictive `Content-Security-Policy` header (`script-src 'self'; object-src 'none'`).

## 5. Cryptographic Signing & Salted KDFs (`VULN-05`)

- **Broken:** Unsigned Base64 JSON tokens and plain SHA-256 password digests allow instant account takeover and offline rainbow-table cracking.
- **Fixed:** Hash passwords with per-user 16-byte random salts via `crypto.scryptSync` and sign session tokens with HMAC-SHA256 verified using `crypto.timingSafeEqual` to eliminate timing side channels.

## 6. Canonical Path Confinement & SSRF Allowlisting (`VULN-06`)

- **Broken:** Joining untrusted filenames with `path.join` permits `../../etc/passwd` traversal, and forwarding arbitrary webhook URLs exposes `169.254.169.254` cloud metadata endpoints.
- **Fixed:** Canonicalize paths with `path.resolve` and assert the resolved path stays strictly inside the base directory (`resolved.startsWith(baseDir + path.sep)`). Validate webhook URLs against HTTPS-only allowlisted hostnames while blocking loopback, RFC1918 private ranges, and link-local metadata IPs.

## 7. Explicit CORS Allowlists & Hardened Production Defaults (`VULN-07`)

- **Broken:** Dynamically reflecting arbitrary `Origin` headers with `Access-Control-Allow-Credentials: true` and leaving `/api/v1/debug/config` accessible in production.
- **Fixed:** Check incoming `Origin` headers against an explicit `TRUSTED_CORS_ORIGINS` allowlist, remove debug routes in production (`404`), and enforce `Helmet` security headers.

## 8. Webhook HMAC Signing & Pinned Supply-Chain Digests (`VULN-08`)

- **Broken:** Mutating invoice payment state from unsigned webhooks and trusting unpinned third-party renderer packages.
- **Fixed:** Verify `X-Vanguard-Signature` HMAC-SHA256 digests in constant time (`crypto.timingSafeEqual`) and require plugin artifacts to match pinned SHA-256 lockfile digests (`PINNED_PLUGIN_DIGESTS`).

## 9. Sanitized Structured Logging & Brute-Force Alerting (`VULN-09`)

- **Broken:** Plaintext log concatenation permitting CRLF log forging, leaking bearer tokens, and allowing unmonitored login bursts.
- **Fixed:** Strip CR/LF control characters (`sanitizeLogField`), emit atomic JSON audit events with secrets redacted (`[REDACTED]`), enforce HTTP `429` throttling, and trigger `BRUTE_FORCE_THRESHOLD_EXCEEDED` alerts.

## 10. Fail-Closed Exception Boundaries & Finite Bounds (`VULN-10`)

- **Broken:** Swallowing approval timeouts in a `catch` block that defaulted `approved = true` (fail-open), accepting negative amounts, and leaking raw stack traces.
- **Fixed:** Validate strict positive finite amounts via `LedgerTransferSchema.strict()`, fail closed (`transferApproved: false`, HTTP `503`) on dependency errors, and return opaque correlation IDs instead of stack traces.

---

## Related Links

- [Hardened Security Primitives Source](../../server/security.ts)
- [Pre-Remediation Vulnerable Baseline](../../vulnerable-app/routes.vulnerable.ts)
- [Input Validation & Boundary Defense](05-input-validation-and-boundaries.md)
