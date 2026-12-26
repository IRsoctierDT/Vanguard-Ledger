/**
 * Repository documents the in-app Repo & README viewer is allowed to read.
 * Shared by the Express allowlist (server.ts) and the static preview snapshot
 * builder (scripts/build-preview-snapshot.ts) so the two can never drift.
 */
export const REPO_FILE_PATHS: readonly string[] = [
  'README.md',
  'docs/guides/01-setup-and-sandboxing.md',
  'docs/guides/02-vulnerability-taxonomy.md',
  'docs/guides/03-live-exploit-lab-workflow.md',
  'docs/guides/04-remediation-patterns.md',
  'docs/guides/05-input-validation-and-boundaries.md',
  'docs/guides/06-verification-and-evaluation.md',
  'docs/guides/07-contributing-new-findings.md',
  'vulnerable-app/routes.vulnerable.ts',
  'server/security.ts',
  'docs/vulnerabilities/01-sql-injection.md',
  'docs/vulnerabilities/02-broken-access-control-idor.md',
  'docs/vulnerabilities/03-mass-assignment.md',
  'docs/vulnerabilities/04-stored-xss-and-csp.md',
  'docs/vulnerabilities/05-broken-auth-token-forgery.md',
  'docs/vulnerabilities/06-path-traversal-and-ssrf.md',
  'docs/vulnerabilities/07-security-misconfiguration.md',
  'docs/vulnerabilities/08-supply-chain-and-integrity.md',
  'docs/vulnerabilities/09-security-logging-and-alerting.md',
  'docs/vulnerabilities/10-mishandling-exceptional-conditions.md',
];
