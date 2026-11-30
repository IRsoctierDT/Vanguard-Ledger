# Detailed Local Setup & Sandboxing Guide

This guide covers full local setup, environment configuration, runtime security controls, and the ephemeral sandboxing architecture used by the **Vanguard Ledger** security audit workbench.

---

## Prerequisites

- **Node.js 20+** (Node 22 LTS recommended)
- **npm 10+**

## 1. Install Dependencies

```bash
npm install
```

Core security and runtime packages installed:

| Package | Role |
| :--- | :--- |
| `express` | Full-stack HTTP API and Vite dev middleware host |
| `sql.js` | Pure WebAssembly SQLite engine for ephemeral per-request sandboxes |
| `zod` | Runtime schema validation and strict DTO property allowlisting |
| `helmet` | HTTP response hardening headers (`nosniff`, `Referrer-Policy`, `HSTS`) |
| `express-rate-limit` | Sliding-window request throttling on `/api/*` endpoints |
| `recharts` | Interactive severity distribution analytics in the audit dashboard |

## 2. Environment Configuration

Copy the template environment file before starting the server:

```bash
cp .env.example .env
```

Optional runtime variables:

- `SESSION_SECRET`: HMAC-SHA256 signing key used by `server/security.ts` for session token verification. When omitted in local development, an ephemeral 32-byte cryptographically random key is generated at startup via `crypto.randomBytes(32)`.
- `NODE_ENV`: Defaults to `development` (serves React via Vite middleware). Set to `production` after `npm run build` to serve static assets from `dist/`.

## 3. Running & Verifying Locally

```bash
# Start full-stack dev server on http://localhost:3000
npm run dev

# Verify server health
curl http://localhost:3000/api/health

# Run TypeScript strict typecheck and production bundle build
npm run lint
npm run build
```

## 4. Ephemeral Sandboxing Architecture

Every exploit test executed against `POST /api/audit/test` or `POST /api/audit/verify-all` runs inside an **isolated, per-request in-memory SQLite instance** (`server/sandboxDb.ts`):

1. No host database files are modified or persisted across requests.
2. Seeded tenants (`sarah@globex.test`, `alex@acme.test`, `admin@vanguard.test`) use synthetic records only.
3. Path traversal (`VULN-06`) and SSRF (`VULN-06`) tests execute against virtualized filesystem maps and URL validators—never reading real host files or issuing unvalidated outbound HTTP requests.
4. Repository file inspection (`GET /api/repo/file`) is strictly confined to a static server-side allowlist in `server.ts`.

---

## Related Links

- [Project README](../../README.md)
- [Hardened Server Entrypoint](../../server.ts)
- [Input Validation & Boundary Defense](05-input-validation-and-boundaries.md)
