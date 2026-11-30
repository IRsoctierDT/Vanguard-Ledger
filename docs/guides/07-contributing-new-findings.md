# Contribute a New Vulnerability Case

Follow this guide to extend Vanguard Ledger with an additional vulnerability finding, live exploit/fix pair, and standalone Markdown audit report.

---

## Contribution Checklist

Every new vulnerability case (`VULN-07`, etc.) must include both a **reproducible vulnerable baseline** and a **verifiable modern remediation**:

1. **Catalog Metadata (`src/shared/auditCatalog.ts`):**
   - Add a `VulnerabilityFinding` entry with ID, OWASP category, CWE, CVSS 3.1 vector & score, `whatWasBroken`, `whyItMattered`, `whatWasChanged`, code diff snippets, and default exploit + legitimate payloads.
2. **Vulnerable Baseline Reference (`vulnerable-app/routes.vulnerable.ts`):**
   - Add the clean, clearly commented pre-remediation handler so reviewers can compare the original flaw side-by-side.
3. **Hardened Control & Lab Engine (`server/security.ts` & `server/labEngine.ts`):**
   - Implement the secure primitive in `server/security.ts`.
   - Wire both `vulnerable` and `remediated` execution branches in `server/labEngine.ts`, running strictly inside the ephemeral `sql.js` sandbox.
   - Update `LabTestRequestSchema` (`vulnId` enum) to include the new ID.
4. **Standalone Audit Report (`docs/vulnerabilities/07-<slug>.md`):**
   - Document *What Was Broken*, *Why It Mattered*, *What Was Changed*, and *Before / After Evidence*.
   - Register the new report path in `REPO_ALLOWLIST` inside `server.ts` and `REPO_FILE_GROUPS` inside `src/components/RepoExplorer.tsx`.
5. **Verify End-to-End:**
   - Run `npm run lint` and `npm run build` with zero errors.
   - Run `POST /api/audit/verify-all` and confirm `passed === total`.

---

## Safety Rules for Contributors

- Never execute shell commands (`child_process`), read arbitrary host filesystem paths, or make real outbound network requests in vulnerable lab branches.
- Always use synthetic tenants and ephemeral per-request in-memory SQLite databases (`createSandboxDb()`).
- Never commit API keys, secrets, or real customer data.

---

## Related Links

- [Project README](../../README.md)
- [Detailed Local Setup & Sandboxing Guide](01-setup-and-sandboxing.md)
- [Automated PoC Verification & Audit Scoring](06-verification-and-evaluation.md)
