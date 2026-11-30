# Input Validation & Boundary Defense

Defense-in-depth starts before business logic or database queries ever execute. This guide documents every ingress validation and boundary guard enforced by the hardened Express server.

---

## Layer 1 — Transport & HTTP Edge Controls (`server.ts`)

1. **Body Size Limiting:** `express.json({ limit: '64kb' })` prevents memory exhaustion from oversized JSON payloads.
2. **Sliding-Window Rate Limiting:** `express-rate-limit` caps `/api/*` endpoints at `120 requests / minute` per client with standard `RateLimit-*` headers (`draft-7`).
3. **Security Headers:** `helmet` enforces `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-DNS-Prefetch-Control: off`, `X-Download-Options: noopen`, and `Strict-Transport-Security`.

## Layer 2 — Strict Runtime DTO Validation (`zod`)

Every write endpoint and lab request validates untrusted input against strict `zod` schemas before executing handlers:

- Unknown keys are explicitly rejected (`.strict()`) to eliminate mass-assignment / BOPLA vectors.
- String lengths, character allowlists, and enum variants (`vulnId`, `mode`) are enforced at the boundary so invalid payloads fail fast with structured `400 Bad Request` errors.

## Layer 3 — Filesystem & Outbound Network Guards (`server/security.ts`)

| Boundary | Threat Mitigated | Enforcement Mechanism |
| :--- | :--- | :--- |
| Document downloads | Directory traversal (`../`, null bytes, URL-encoded dots) | Strict filename regex + canonical `path.resolve` prefix confinement |
| Repository file viewer | Arbitrary local file read | Static `REPO_ALLOWLIST` map lookup (no user string passed directly to `fs.readFileSync`) |
| Outbound webhooks | Cloud metadata & internal LAN SSRF | `https:` protocol enforcement + IPv4/IPv6 private/link-local/loopback blocklist + hostname allowlist |

---

## Related Links

- [Hardened Security Primitives Source](../../server/security.ts)
- [VULN-03 Mass Assignment Report](../vulnerabilities/03-mass-assignment.md)
- [VULN-06 Path Traversal & SSRF Report](../vulnerabilities/06-path-traversal-and-ssrf.md)
