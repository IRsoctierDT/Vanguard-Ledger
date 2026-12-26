/**
 * Records real lab-engine output for the static dashboard preview.
 *
 * The hosted preview has no backend. This script runs the same engine the
 * Express routes use (server/labEngine.ts) for every built-in payload preset,
 * in both vulnerable and remediated modes, and writes the results to
 * public/preview-snapshot.json. Nothing in the snapshot is hand-written.
 *
 * Usage: tsx scripts/build-preview-snapshot.ts
 */
import fs from 'node:fs';
import path from 'node:path';
import { VULNERABILITY_FINDINGS } from '../src/shared/auditCatalog.ts';
import { REPO_FILE_PATHS } from '../src/shared/repoFiles.ts';
import { runLabExecution, type ExecutionMode } from '../server/labEngine.ts';

const MODES: ExecutionMode[] = ['vulnerable', 'remediated'];

function labTestKey(vulnId: string, mode: string, payload: string, secondaryPayload: string): string {
  return JSON.stringify([vulnId, mode, payload, secondaryPayload]);
}

async function main(): Promise<void> {
  const root = process.cwd();
  const tests: Record<string, unknown> = {};

  for (const finding of VULNERABILITY_FINDINGS) {
    const { defaultPayload, secondaryDefault, presets } = finding.labConfig;
    const payloads = new Set<string>([defaultPayload, ...presets.map((p) => p.value)]);
    // A preset without its own secondary value keeps whichever one is already
    // in the form, so record every payload against every secondary value.
    const secondaries = new Set<string>(['', secondaryDefault ?? '']);
    for (const preset of presets) {
      if (preset.secondaryValue !== undefined) secondaries.add(preset.secondaryValue);
    }

    for (const payload of payloads) {
      for (const secondaryPayload of secondaries) {
        for (const mode of MODES) {
          tests[labTestKey(finding.id, mode, payload, secondaryPayload)] = await runLabExecution({
            vulnId: finding.id,
            mode,
            payload,
            secondaryPayload,
          });
        }
      }
    }
  }

  // Mirrors POST /api/audit/verify-all in server.ts.
  const results = VULNERABILITY_FINDINGS.map((finding) => {
    const payload = finding.labConfig.defaultPayload;
    const secondary = finding.labConfig.secondaryDefault ?? '';
    const before = tests[labTestKey(finding.id, 'vulnerable', payload, secondary)] as { verdict: string };
    const after = tests[labTestKey(finding.id, 'remediated', payload, secondary)] as { verdict: string };
    return {
      vulnId: finding.id,
      title: finding.shortTitle,
      severity: finding.severity,
      before,
      after,
      verifiedRemediated: before.verdict === 'exploited' && after.verdict === 'blocked',
    };
  });
  const generatedAt = new Date().toISOString();
  const verifyAll = {
    executedAt: generatedAt,
    total: results.length,
    passed: results.filter((r) => r.verifiedRemediated).length,
    results,
  };

  const files: Record<string, string> = {};
  for (const relPath of REPO_FILE_PATHS) {
    files[relPath] = fs.readFileSync(path.resolve(root, relPath), 'utf8');
  }

  const outDir = path.resolve(root, 'public');
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'preview-snapshot.json');
  fs.writeFileSync(outFile, JSON.stringify({ generatedAt, verifyAll, tests, files }));

  console.log(
    `Preview snapshot written: ${Object.keys(tests).length} recorded lab runs, ` +
      `${verifyAll.passed}/${verifyAll.total} findings verified remediated, ` +
      `${Object.keys(files).length} repository files.`,
  );
}

main().catch((err) => {
  console.error('Failed to build preview snapshot:', err);
  process.exit(1);
});
