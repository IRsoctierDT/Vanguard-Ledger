# Automated PoC Verification & Audit Scoring

To prove that every remediation works beyond static code review, Vanguard Ledger includes an automated 20-request proof-of-concept verification suite and live audit progress metrics across all ten OWASP Top 10 (2025) classes.

---

## 1. Automated 20-Test Verification Suite (`POST /api/audit/verify-all`)

Triggering **Run Verification Suite** in the Audit Overview (or calling `POST /api/audit/verify-all`) executes all ten exploit payloads (`VULN-01` through `VULN-10`) against **both** engines concurrently:

1. **Before (Vulnerable Baseline):** Confirms the exploit succeeds (`verdict === "exploited"`), proving the test payload genuinely reproduces the vulnerability.
2. **After (Remediated Handler):** Confirms the exact same payload is neutralized (`verdict === "blocked"`), returning safe status codes and zero unauthorized data.
3. **Pass Condition:** A finding is marked `verifiedRemediated: true` **only** when `before.verdict === "exploited" && after.verdict === "blocked"`.

```bash
curl -s -X POST http://localhost:3000/api/audit/verify-all | jq '{total, passed, executedAt}'
```

Expected output:

```json
{
  "total": 10,
  "passed": 10,
  "executedAt": "2026-11-29T20:30:00.000Z"
}
```

## 2. Finding Lifecycle States

Each finding progresses through four auditable statuses tracked in the Security Summary card and Findings Register:

- `open` — Discovered and reproducible on baseline; no patch applied yet.
- `in_progress` — Remediation under active implementation or review.
- `remediated` — Security fix merged into hardened backend handlers.
- `verified` — Live before/after PoC test confirmed `exploited → blocked`.

## 3. Quantitative Risk Visualizations

- **Security Summary Card:** Tracks all 10 findings, live PoC verification rate, completion percentage, and peak/mean CVSS 3.1 scores.
- **Vulnerability Severity Distribution:** Visualizes all four risk tiers (`Critical`, `High`, `Medium`, `Low`) with interactive cross-filtering into the Findings Register.
- **2×2 Risk Matrix:** Plots CVSS 3.1 Exploitability vs. Impact across all four risk quadrants.

---

## Related Links

- [Using the Live Exploit & Remediation Lab](03-live-exploit-lab-workflow.md)
- [Contribute a New Vulnerability Case](07-contributing-new-findings.md)
