# Vanguard Ledger — Web App Security Audit

A full-stack web application security audit and remediation portfolio project built with modern TypeScript, React 19, Express, SQLite (`sql.js`), Zod, and Helmet.

This repository audits **Vanguard Ledger**, a multi-tenant B2B invoicing and finance portal, documenting six high-impact OWASP web vulnerabilities from initial discovery through production-grade remediation and live HTTP verification.

---

## What This Project Demonstrates

- **Finding real vulnerabilities beyond surface checklists:** Identifying root causes across SQL query construction, object-level authorization, mass assignment, DOM injection, cryptographic token verification, and filesystem/network boundaries.
- **Modern framework remediation:** Fixing every issue using real-world engineering patterns—parameterized SQLite prepared statements, strict `Zod` DTO schemas, `crypto.scrypt` + HMAC-SHA256 constant-time verification, `Helmet` security headers, `express-rate-limit`, and canonical `path.resolve` confinement.
- **Verifiable before/after proof:** Every finding includes a dedicated audit document plus an interactive **Live Exploit & Fix Lab** that executes real requests against an isolated in-memory SQLite engine so reviewers can toggle between the vulnerable baseline and the remediated implementation.

---

## Findings Summary

| ID | Vulnerability | Severity | CVSS 3.1 | OWASP Category | Status | Report |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **VULN-01** | SQL Injection in Invoice Search | Critical | 9.8 | A03:2021 — Injection | Remediated | [01-sql-injection.md](docs/vulnerabilities/01-sql-injection.md) |
| **VULN-02** | Broken Object Level Authorization (IDOR) | Critical | 8.6 | A01:2021 — Broken Access Control | Remediated | [02-broken-access-control-idor.md](docs/vulnerabilities/02-broken-access-control-idor.md) |
| **VULN-03** | Mass Assignment & Privilege Escalation | High | 8.8 | API3:2023 — BOPLA | Remediated | [03-mass-assignment.md](docs/vulnerabilities/03-mass-assignment.md) |
| **VULN-04** | Stored XSS in Invoice Notes & Missing CSP | High | 8.2 | A03:2021 — Injection | Remediated | [04-stored-xss-and-csp.md](docs/vulnerabilities/04-stored-xss-and-csp.md) |
| **VULN-05** | Unsigned Token Forgery & Unsalted Hashing | High | 9.1 | A07:2021 — Auth Failures | Remediated | [05-broken-auth-token-forgery.md](docs/vulnerabilities/05-broken-auth-token-forgery.md) |
| **VULN-06** | Path Traversal & Webhook SSRF | Medium | 7.5 | A10:2021 — SSRF / A01 | Remediated | [06-path-traversal-and-ssrf.md](docs/vulnerabilities/06-path-traversal-and-ssrf.md) |

---

## Repository Structure

```text
.
├── README.md                              # Project overview and audit summary
├── vulnerable-app/
│   └── routes.vulnerable.ts               # Pre-remediation baseline handlers (audit reference only)
├── server/
│   ├── security.ts                        # Hardened crypto, Zod schemas, path & SSRF guards
│   ├── sandboxDb.ts                       # Isolated ephemeral in-memory SQLite seed engine
│   └── labEngine.ts                       # Live before/after verification API engine
├── server.ts                              # Hardened Express + Vite server (Helmet + rate limiting)
├── docs/
│   └── vulnerabilities/
│       ├── 01-sql-injection.md
│       ├── 02-broken-access-control-idor.md
│       ├── 03-mass-assignment.md
│       ├── 04-stored-xss-and-csp.md
│       ├── 05-broken-auth-token-forgery.md
│       └── 06-path-traversal-and-ssrf.md
└── src/                                   # React 19 + Tailwind CSS v4 interactive audit workbench
```

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Lucide Icons
- **Backend:** Express 4, Node.js `node:crypto` (`scryptSync`, `createHmac`, `timingSafeEqual`), `sql.js` (isolated in-memory SQLite)
- **Security Controls:** `zod` (strict runtime schema allowlisting), `helmet` (HTTP security headers), `express-rate-limit` (brute-force protection)

---

## Running Locally

```bash
# 1. Install dependencies
npm install

# 2. (Optional) Configure SESSION_SECRET in .env
cp .env.example .env

# 3. Start the full-stack audit workbench on http://localhost:3000
npm run dev

# 4. Run TypeScript type check and production build
npm run lint
npm run build
```

---

## Safety & Sandboxing Note

All vulnerable code comparisons inside the interactive lab run strictly against **ephemeral, per-request in-memory SQLite instances** seeded with synthetic test tenants (`sarah@globex.test`, `alex@acme.test`, `admin@vanguard.test`) and virtual path/URL tables. The live Express server never reads arbitrary host files, never makes unvalidated outbound network calls, and never executes untrusted HTML or shell commands.
