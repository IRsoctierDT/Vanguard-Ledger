# Vanguard Ledger — Web App Security Audit

A full-stack web application security audit and remediation portfolio project built with modern TypeScript, React 19, Express, SQLite (`sql.js`), Zod, and Helmet.

This repository audits **Vanguard Ledger**, a multi-tenant B2B invoicing and finance portal, documenting **ten** web and API vulnerability classes spanning the complete **OWASP Top 10 (2025)** and **OWASP API Security Top 10** from initial discovery through production-grade remediation and live HTTP verification.

---

## Dashboard Preview

**Live preview:** https://irsoctierdt.github.io/Vanguard-Ledger/

The hosted preview is a static build with no backend. Its lab results are recorded output from the real engine (`server/labEngine.ts`), captured at build time by `scripts/build-preview-snapshot.ts` for every built-in payload preset. Custom payloads and live execution need the local server: `npm run dev`.

![Audit overview](docs/preview/overview.png)

![Live exploit and remediation lab, before/after comparison](docs/preview/exploit-lab.png)

![Risk taxonomy](docs/preview/risk-taxonomy.png)

The preview is built and published by [`.github/workflows/pages.yml`](.github/workflows/pages.yml) (`npm run build:preview`).

---

## What This Project Demonstrates

- **Finding real vulnerabilities beyond surface checklists:** Identifying root causes across SQL query construction, object-level authorization, mass assignment, DOM injection, cryptographic token verification, and filesystem/network boundaries.
- **Modern framework remediation:** Fixing every issue using real-world engineering patterns—parameterized SQLite prepared statements, strict `Zod` DTO schemas, `crypto.scrypt` + HMAC-SHA256 constant-time verification, `Helmet` security headers, `express-rate-limit`, and canonical `path.resolve` confinement.
- **Verifiable before/after proof:** Every finding includes a dedicated audit document plus an interactive **Live Exploit & Fix Lab** that executes real requests against an isolated in-memory SQLite engine so reviewers can toggle between the vulnerable baseline and the remediated implementation.

---

## Findings Summary

| ID | Vulnerability | Severity | CVSS 3.1 | OWASP Top 10 (2025) / API Top 10 | Status | Report |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **VULN-01** | SQL Injection in Invoice Search | Critical | 9.8 | A05:2025 — Injection | Remediated | [01-sql-injection.md](docs/vulnerabilities/01-sql-injection.md) |
| **VULN-02** | Broken Object Level Authorization (IDOR) | Critical | 8.6 | A01:2025 — Broken Access Control / API1 | Remediated | [02-broken-access-control-idor.md](docs/vulnerabilities/02-broken-access-control-idor.md) |
| **VULN-03** | Mass Assignment & Privilege Escalation | High | 8.8 | A06:2025 — Insecure Design / API3 BOPLA | Remediated | [03-mass-assignment.md](docs/vulnerabilities/03-mass-assignment.md) |
| **VULN-04** | Stored XSS in Invoice Notes & Missing CSP | High | 8.2 | A05:2025 — Injection | Remediated | [04-stored-xss-and-csp.md](docs/vulnerabilities/04-stored-xss-and-csp.md) |
| **VULN-05** | Unsigned Token Forgery & Unsalted Hashing | High | 9.1 | A07:2025 — Auth & A04:2025 — Crypto / API2 | Remediated | [05-broken-auth-token-forgery.md](docs/vulnerabilities/05-broken-auth-token-forgery.md) |
| **VULN-06** | Path Traversal & Webhook SSRF | Medium | 7.5 | A01:2025 — Broken Access Control (SSRF) / API7 | Remediated | [06-path-traversal-and-ssrf.md](docs/vulnerabilities/06-path-traversal-and-ssrf.md) |
| **VULN-07** | Permissive CORS Reflection & Exposed Debug Config | High | 8.1 | A02:2025 — Security Misconfiguration / API8 & API9 | Remediated | [07-security-misconfiguration.md](docs/vulnerabilities/07-security-misconfiguration.md) |
| **VULN-08** | Unverified Webhook Payloads & Unpinned Plugin Integrity | High | 8.1 | A03:2025 — Supply Chain & A08:2025 — Integrity / API10 | Remediated | [08-supply-chain-and-integrity.md](docs/vulnerabilities/08-supply-chain-and-integrity.md) |
| **VULN-09** | CRLF Log Injection, Token Leakage & Missing Alerting | Low | 3.7 | A09:2025 — Security Logging & Alerting / API4 | Remediated | [09-security-logging-and-alerting.md](docs/vulnerabilities/09-security-logging-and-alerting.md) |
| **VULN-10** | Fail-Open Authorization Exception & Error Leakage | Medium | 5.9 | A10:2025 — Mishandling of Exceptional Conditions / API6 | Remediated | [10-mishandling-exceptional-conditions.md](docs/vulnerabilities/10-mishandling-exceptional-conditions.md) |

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
│   ├── guides/
│   │   ├── 01-setup-and-sandboxing.md
│   │   ├── 02-vulnerability-taxonomy.md
│   │   ├── 03-live-exploit-lab-workflow.md
│   │   ├── 04-remediation-patterns.md
│   │   ├── 05-input-validation-and-boundaries.md
│   │   ├── 06-verification-and-evaluation.md
│   │   └── 07-contributing-new-findings.md
│   └── vulnerabilities/
│       ├── 01-sql-injection.md
│       ├── 02-broken-access-control-idor.md
│       ├── 03-mass-assignment.md
│       ├── 04-stored-xss-and-csp.md
│       ├── 05-broken-auth-token-forgery.md
│       ├── 06-path-traversal-and-ssrf.md
│       ├── 07-security-misconfiguration.md
│       ├── 08-supply-chain-and-integrity.md
│       ├── 09-security-logging-and-alerting.md
│       └── 10-mishandling-exceptional-conditions.md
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

## Testing

Unit tests use [Vitest](https://vitest.dev) and live in `tests/`.

```bash
npm test             # run once
npm run test:watch   # re-run on change
```

`tests/security.test.ts` covers the remediation helpers in `server/security.ts`: HTML escaping, password hashing, access-token signing and forgery rejection, export-filename confinement, and SSRF filtering of webhook URLs.

### Run/debug configurations

| IDE | Location | Configurations |
|---|---|---|
| VS Code / Cursor | `.vscode/launch.json` | Dev server, Open dashboard in Chrome, Tests (Vitest), Debug current test file |
| PyCharm / WebStorm | `.run/*.run.xml` | Dev server, Tests (Vitest) |

---

## Learn More

Explore the full documentation suite to go deeper into local sandboxing, vulnerability classes, live exploit reproduction, hardening patterns, automated verification, and adding new findings:

- [Detailed Local Setup & Sandboxing Guide](docs/guides/01-setup-and-sandboxing.md) — Environment configuration, runtime dependencies, and per-request `sql.js` sandbox isolation.
- [Introduction to Audited Vulnerability Classes](docs/guides/02-vulnerability-taxonomy.md) — Complete OWASP Top 10 (2025) / API Security Top 10 coverage, CVSS 3.1 risk vectors, and trust-boundary mapping.
- [Using the Live Exploit & Remediation Lab](docs/guides/03-live-exploit-lab-workflow.md) — Running before/after HTTP payloads interactively or via `POST /api/audit/test`.
- [Hardening & Remediation Patterns Walkthrough](docs/guides/04-remediation-patterns.md) — Code-level fixes across `vulnerable-app/routes.vulnerable.ts` and `server/security.ts`.
- [Input Validation & Boundary Defense](docs/guides/05-input-validation-and-boundaries.md) — Express rate limits, strict Zod DTO schemas, canonical path confinement, and SSRF protection.
- [Automated PoC Verification & Audit Scoring](docs/guides/06-verification-and-evaluation.md) — Executing the 20-check verification suite (`POST /api/audit/verify-all`) and interpreting audit metrics.
- [Contribute a New Vulnerability Case](docs/guides/07-contributing-new-findings.md) — Checklist and safety guidelines for adding a new finding, lab handler, and audit report.

---

## Safety & Sandboxing Note

All vulnerable code comparisons inside the interactive lab run strictly against **ephemeral, per-request in-memory SQLite instances** seeded with synthetic test tenants (`sarah@globex.test`, `alex@acme.test`, `admin@vanguard.test`) and virtual path/URL tables. The live Express server never reads arbitrary host files, never makes unvalidated outbound network calls, and never executes untrusted HTML or shell commands.
