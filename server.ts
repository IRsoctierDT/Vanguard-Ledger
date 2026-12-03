import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { VULNERABILITY_FINDINGS } from './src/shared/auditCatalog.ts';
import { LabTestRequestSchema, runLabExecution } from './server/labEngine.ts';

async function startServer() {
  const app = express();
  const PORT = 3000;
  const isProd = process.env.NODE_ENV === 'production';

  app.set('trust proxy', 1);

  // Modern HTTP security headers via Helmet.
  // Cross-origin & framing policies are relaxed so a hosted preview proxy/iframe can embed the workbench.
  app.use(
    helmet({
      frameguard: false,
      contentSecurityPolicy: false,
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
    }),
  );

  // Restrict request body size to mitigate large-payload DoS.
  app.use(express.json({ limit: '64kb' }));

  // Rate limiting on API routes to demonstrate real brute-force and abuse protection.
  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 120,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'Too many requests from this client; please retry shortly.' },
  });
  app.use('/api', apiLimiter);

  // Health & security posture endpoint
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      targetApp: 'Vanguard Ledger',
      findingsTotal: VULNERABILITY_FINDINGS.length,
      findingsRemediated: VULNERABILITY_FINDINGS.filter((f) => f.status === 'Remediated').length,
    });
  });

  // Return structured vulnerability catalog
  app.get('/api/audit/findings', (_req, res) => {
    res.json({ findings: VULNERABILITY_FINDINGS });
  });

  // Execute a single live Before-vs-After security test on the backend engine
  app.post('/api/audit/test', async (req, res) => {
    const parsed = LabTestRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: 'Invalid audit test request payload.',
        details: parsed.error.issues.map((i) => i.message),
      });
    }

    try {
      const result = await runLabExecution(parsed.data);
      return res.json(result);
    } catch (err) {
      console.error('Audit lab execution failed:', err);
      return res.status(500).json({ error: 'Internal audit engine error.' });
    }
  });

  // Run all 6 exploit payloads against BOTH vulnerable baseline & remediated code
  app.post('/api/audit/verify-all', async (_req, res) => {
    try {
      const suiteResults = await Promise.all(
        VULNERABILITY_FINDINGS.map(async (finding) => {
          const [before, after] = await Promise.all([
            runLabExecution({
              vulnId: finding.id,
              mode: 'vulnerable',
              payload: finding.labConfig.defaultPayload,
              secondaryPayload: finding.labConfig.secondaryDefault ?? '',
            }),
            runLabExecution({
              vulnId: finding.id,
              mode: 'remediated',
              payload: finding.labConfig.defaultPayload,
              secondaryPayload: finding.labConfig.secondaryDefault ?? '',
            }),
          ]);
          return {
            vulnId: finding.id,
            title: finding.shortTitle,
            severity: finding.severity,
            before,
            after,
            verifiedRemediated: before.verdict === 'exploited' && after.verdict === 'blocked',
          };
        }),
      );

      return res.json({
        executedAt: new Date().toISOString(),
        total: suiteResults.length,
        passed: suiteResults.filter((r) => r.verifiedRemediated).length,
        results: suiteResults,
      });
    } catch (err) {
      console.error('Verification suite error:', err);
      return res.status(500).json({ error: 'Failed to execute verification suite.' });
    }
  });

  // Allowlist-confined repository document reader for the in-app Repo & README viewer
  const REPO_ALLOWLIST: Record<string, string> = {
    'README.md': path.resolve(process.cwd(), 'README.md'),
    'docs/guides/01-setup-and-sandboxing.md': path.resolve(
      process.cwd(),
      'docs/guides/01-setup-and-sandboxing.md',
    ),
    'docs/guides/02-vulnerability-taxonomy.md': path.resolve(
      process.cwd(),
      'docs/guides/02-vulnerability-taxonomy.md',
    ),
    'docs/guides/03-live-exploit-lab-workflow.md': path.resolve(
      process.cwd(),
      'docs/guides/03-live-exploit-lab-workflow.md',
    ),
    'docs/guides/04-remediation-patterns.md': path.resolve(
      process.cwd(),
      'docs/guides/04-remediation-patterns.md',
    ),
    'docs/guides/05-input-validation-and-boundaries.md': path.resolve(
      process.cwd(),
      'docs/guides/05-input-validation-and-boundaries.md',
    ),
    'docs/guides/06-verification-and-evaluation.md': path.resolve(
      process.cwd(),
      'docs/guides/06-verification-and-evaluation.md',
    ),
    'docs/guides/07-contributing-new-findings.md': path.resolve(
      process.cwd(),
      'docs/guides/07-contributing-new-findings.md',
    ),
    'vulnerable-app/routes.vulnerable.ts': path.resolve(process.cwd(), 'vulnerable-app/routes.vulnerable.ts'),
    'server/security.ts': path.resolve(process.cwd(), 'server/security.ts'),
    'docs/vulnerabilities/01-sql-injection.md': path.resolve(process.cwd(), 'docs/vulnerabilities/01-sql-injection.md'),
    'docs/vulnerabilities/02-broken-access-control-idor.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/02-broken-access-control-idor.md',
    ),
    'docs/vulnerabilities/03-mass-assignment.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/03-mass-assignment.md',
    ),
    'docs/vulnerabilities/04-stored-xss-and-csp.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/04-stored-xss-and-csp.md',
    ),
    'docs/vulnerabilities/05-broken-auth-token-forgery.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/05-broken-auth-token-forgery.md',
    ),
    'docs/vulnerabilities/06-path-traversal-and-ssrf.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/06-path-traversal-and-ssrf.md',
    ),
    'docs/vulnerabilities/07-security-misconfiguration.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/07-security-misconfiguration.md',
    ),
    'docs/vulnerabilities/08-supply-chain-and-integrity.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/08-supply-chain-and-integrity.md',
    ),
    'docs/vulnerabilities/09-security-logging-and-alerting.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/09-security-logging-and-alerting.md',
    ),
    'docs/vulnerabilities/10-mishandling-exceptional-conditions.md': path.resolve(
      process.cwd(),
      'docs/vulnerabilities/10-mishandling-exceptional-conditions.md',
    ),
  };

  app.get('/api/repo/files', (_req, res) => {
    res.json({ files: Object.keys(REPO_ALLOWLIST) });
  });

  app.get('/api/repo/file', (req, res) => {
    const requested = typeof req.query.path === 'string' ? req.query.path : '';
    const resolvedPath = REPO_ALLOWLIST[requested];
    if (!resolvedPath || !fs.existsSync(resolvedPath)) {
      return res.status(404).json({ error: 'Requested repository file is not available.' });
    }
    const content = fs.readFileSync(resolvedPath, 'utf8');
    return res.json({ path: requested, content });
  });

  const httpServer = http.createServer(app);

  if (!isProd) {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Vanguard Ledger Security Audit server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
