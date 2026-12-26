import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  Loader2,
  Play,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { AUDIT_METADATA, VULNERABILITY_FINDINGS, type Severity } from '../shared/auditCatalog';
import {
  severityTextClass,
  type FindingStatus,
  type VerificationSuiteResponse,
  type WorkspaceView,
} from '../types/audit';
import { AuditProgressSlider } from './AuditProgressSlider';
import { LearnMoreSection } from './LearnMoreSection';
import { RiskMatrix } from './RiskMatrix';
import { SeverityDistributionChart } from './SeverityDistributionChart';
import { FindingStatusIndicator } from './StatusIndicator';

interface AuditOverviewProps {
  onNavigate: (next: WorkspaceView) => void;
  findingStatuses: Record<string, FindingStatus>;
  onScrubStage: (stage: number) => void;
  suiteResult: VerificationSuiteResponse | null;
  suiteRunning: boolean;
  suiteError: string | null;
  onRunVerificationSuite: () => void;
}

const ARCH_IMAGE_PATH = `${import.meta.env.BASE_URL}src/assets/images/security_architecture_schematic_1795722366298.jpg`;

export function AuditOverview({
  onNavigate,
  findingStatuses,
  onScrubStage,
  suiteResult,
  suiteRunning,
  suiteError,
  onRunVerificationSuite,
}: AuditOverviewProps) {
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [imgFailed, setImgFailed] = useState(false);

  const filteredFindings = VULNERABILITY_FINDINGS.filter((item) => {
    if (severityFilter !== 'All' && item.severity !== severityFilter) {
      return false;
    }
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      item.id.toLowerCase().includes(q) ||
      item.title.toLowerCase().includes(q) ||
      item.owasp.toLowerCase().includes(q) ||
      item.endpoint.toLowerCase().includes(q)
    );
  });

  const totalFindings = VULNERABILITY_FINDINGS.length;
  const criticalCount = VULNERABILITY_FINDINGS.filter((f) => f.severity === 'Critical').length;
  const highCount = VULNERABILITY_FINDINGS.filter((f) => f.severity === 'High').length;
  const mediumCount = VULNERABILITY_FINDINGS.filter((f) => f.severity === 'Medium').length;
  const lowCount = VULNERABILITY_FINDINGS.filter((f) => f.severity === 'Low').length;

  const verifiedFindings = VULNERABILITY_FINDINGS.filter(
    (f) => (findingStatuses[f.id] ?? 'remediated') === 'verified',
  ).length;
  const remediatedOnlyFindings = VULNERABILITY_FINDINGS.filter(
    (f) => (findingStatuses[f.id] ?? 'remediated') === 'remediated',
  ).length;
  const inProgressFindings = VULNERABILITY_FINDINGS.filter(
    (f) => (findingStatuses[f.id] ?? 'remediated') === 'in_progress',
  ).length;
  const openFindings = VULNERABILITY_FINDINGS.filter(
    (f) => (findingStatuses[f.id] ?? 'remediated') === 'open',
  ).length;

  const completedFindings = verifiedFindings + remediatedOnlyFindings;
  const completionPct = Math.round((completedFindings / totalFindings) * 100);
  const verifiedPct = Math.round((verifiedFindings / totalFindings) * 100);
  const remediatedOnlyPct = Math.round((remediatedOnlyFindings / totalFindings) * 100);
  const inProgressPct = Math.round((inProgressFindings / totalFindings) * 100);

  const highestCvss = Math.max(
    ...VULNERABILITY_FINDINGS.map((f) => Number.parseFloat(f.cvssScore)),
  ).toFixed(1);
  const avgCvss = (
    VULNERABILITY_FINDINGS.reduce((sum, f) => sum + Number.parseFloat(f.cvssScore), 0) /
    totalFindings
  ).toFixed(2);

  return (
    <div className="space-y-8">
      {/* 2-Column Balanced Executive Summary Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        <div className="lg:col-span-7 flex flex-col justify-between bg-[#111827] border border-slate-800 rounded-xl p-6 sm:p-8">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>Target: {AUDIT_METADATA.targetApp}</span>
              <span aria-hidden="true">·</span>
              <span>{AUDIT_METADATA.targetVersion}</span>
              <span aria-hidden="true">·</span>
              <span>{AUDIT_METADATA.auditDate}</span>
            </div>

            <h1 className="mt-3 text-2xl sm:text-3xl font-bold tracking-tight text-slate-50 leading-tight">
              Web Application Security Audit &amp; Remediation Report
            </h1>

            <p className="mt-3 text-sm sm:text-base text-slate-300 leading-relaxed max-w-2xl">
              End-to-end security assessment of a modern B2B invoicing platform spanning all ten
              OWASP Top 10 (2025) and OWASP API Security Top 10 classes—covering injection, access
              control, insecure design, cryptographic auth, security misconfiguration, supply-chain
              integrity, logging/alerting, and fail-closed exception handling with live HTTP proof.
            </p>

            <div className="mt-5 text-xs text-slate-400 font-mono">
              {AUDIT_METADATA.stack}
            </div>
          </div>

          <div className="mt-7 pt-6 border-t border-slate-800 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate({ kind: 'lab', vulnId: 'VULN-01' })}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 focus-visible:ring-offset-[#111827]"
            >
              <FlaskConical className="w-4 h-4" aria-hidden="true" />
              <span>Open Live Exploit Lab</span>
            </button>

            <button
              type="button"
              onClick={onRunVerificationSuite}
              disabled={suiteRunning}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-100 bg-slate-900 border border-slate-700 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              {suiteRunning ? (
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-4 h-4" aria-hidden="true" />
              )}
              <span>
                {suiteRunning
                  ? `Running ${totalFindings} PoC Tests...`
                  : 'Run Verification Suite'}
              </span>
            </button>
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="relative flex-1 min-h-[220px] bg-[#0B1120] overflow-hidden">
            {!imgFailed ? (
              <img
                src={ARCH_IMAGE_PATH}
                alt="Isometric schematic of web application security boundaries covering client browser, API validation layer, parameterized database vault, and confined file storage"
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="w-full h-full lg:h-full object-cover invert hue-rotate-180 brightness-95 contrast-110 opacity-90"
              />
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center p-8 text-center bg-gradient-to-br from-slate-900 to-slate-950">
                <Shield className="w-10 h-10 text-blue-400 mb-3" aria-hidden="true" />
                <div className="text-sm font-semibold text-slate-100">
                  Defense-in-Depth Trust Boundaries
                </div>
                <div className="text-xs text-slate-400 mt-1">
                  Client Browser · Express + Zod + Helmet · SQLite · Confined Storage
                </div>
              </div>
            )}
          </div>
          <div className="px-5 py-3.5 border-t border-slate-800 bg-[#0D1321] flex items-center justify-between text-xs text-slate-400">
            <span>Trust Boundary Architecture</span>
            <span className="font-mono text-slate-200">Client · API · DB · FS</span>
          </div>
        </div>
      </section>

      {/* Security Summary Card */}
      <section
        aria-label="Security Summary"
        className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden"
      >
        <div className="p-6 border-b border-slate-800 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-slate-50">Security Summary</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Aggregated vulnerability posture, live PoC verification rate, and overall audit
                completion.
              </p>
            </div>
            <div className="sm:text-right">
              <div
                className={`text-2xl font-bold font-mono tabular-nums leading-none ${
                  completionPct === 100
                    ? 'text-emerald-400'
                    : completionPct > 0
                      ? 'text-blue-400'
                      : 'text-red-400'
                }`}
              >
                {completionPct}%
              </div>
              <div className="text-[11px] font-medium text-slate-400 mt-1">Audit Completion</div>
            </div>
          </div>

          <div className="space-y-2.5">
            <div
              role="progressbar"
              aria-label="Audit completion progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={completionPct}
              aria-valuetext={`${completionPct}% audit completion (${verifiedFindings} verified live, ${remediatedOnlyFindings} remediated, ${inProgressFindings} in progress, ${openFindings} open)`}
              className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden flex border border-slate-700/70"
            >
              {verifiedPct > 0 && (
                <div
                  className="h-full bg-emerald-400 transition-all duration-200"
                  style={{ width: `${verifiedPct}%` }}
                />
              )}
              {remediatedOnlyPct > 0 && (
                <div
                  className="h-full bg-blue-500 transition-all duration-200"
                  style={{ width: `${remediatedOnlyPct}%` }}
                />
              )}
              {inProgressPct > 0 && (
                <div
                  className="h-full bg-amber-400 transition-all duration-200"
                  style={{ width: `${inProgressPct}%` }}
                />
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
                  <span>Verified Live</span>
                  <span className="font-mono tabular-nums text-slate-200 font-medium">
                    {verifiedFindings} ({verifiedPct}%)
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-blue-500" aria-hidden="true" />
                  <span>Remediated</span>
                  <span className="font-mono tabular-nums text-slate-200 font-medium">
                    {remediatedOnlyFindings} ({remediatedOnlyPct}%)
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-amber-400" aria-hidden="true" />
                  <span>In Progress</span>
                  <span className="font-mono tabular-nums text-slate-200 font-medium">
                    {inProgressFindings}
                  </span>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-red-500" aria-hidden="true" />
                  <span>Open</span>
                  <span className="font-mono tabular-nums text-slate-200 font-medium">
                    {openFindings}
                  </span>
                </span>
              </div>

              <span className="font-mono tabular-nums text-slate-300">
                {completedFindings} of {totalFindings} resolved
              </span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">Total Vulnerabilities</div>
            <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-50">
              {totalFindings}
            </div>
            <div className="mt-1 text-xs text-slate-400">
              {criticalCount} Critical · {highCount} High · {mediumCount} Medium · {lowCount} Low
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">Verified Remediations</div>
            <div
              className={`mt-1.5 text-2xl font-bold font-mono tabular-nums ${
                verifiedFindings === totalFindings ? 'text-emerald-400' : 'text-slate-50'
              }`}
            >
              {verifiedFindings} / {totalFindings}
            </div>
            <div className="mt-1 text-xs text-slate-400">
              {verifiedFindings === totalFindings
                ? '100% live PoC verified'
                : `${verifiedPct}% confirmed via live lab`}
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">Audit Completion</div>
            <div
              className={`mt-1.5 text-2xl font-bold font-mono tabular-nums ${
                completedFindings === totalFindings
                  ? 'text-emerald-400'
                  : completedFindings > 0
                    ? 'text-blue-400'
                    : 'text-red-400'
              }`}
            >
              {completionPct}%
            </div>
            <div className="mt-1 text-xs text-slate-400">
              {completedFindings} patched · {openFindings} open
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs font-medium text-slate-400">Peak CVSS 3.1 Score</div>
            <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-red-400">
              {highestCvss}
            </div>
            <div className="mt-1 text-xs text-slate-400">
              Mean <span className="font-mono tabular-nums text-slate-300">{avgCvss}</span> across
              scope
            </div>
          </div>
        </div>
      </section>

      {/* Interactive Audit Progress Slider */}
      <AuditProgressSlider findingStatuses={findingStatuses} onScrubStage={onScrubStage} />

      {/* Vulnerability Severity Distribution Pie Chart (Recharts) */}
      <SeverityDistributionChart
        findingStatuses={findingStatuses}
        activeSeverityFilter={severityFilter}
        onSelectSeverityFilter={setSeverityFilter}
      />

      {/* 2x2 Exploitability vs Impact Risk Matrix */}
      <RiskMatrix findingStatuses={findingStatuses} onNavigate={onNavigate} />

      {/* Live Verification Suite Output */}
      {suiteError && (
        <div
          role="alert"
          className="bg-red-950/40 border border-red-900/70 rounded-xl p-4 text-sm text-red-200 flex items-center gap-2.5"
        >
          <ShieldAlert className="w-4 h-4 shrink-0 text-red-400" aria-hidden="true" />
          <span>{suiteError}</span>
        </div>
      )}

      {suiteResult && (
        <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-50">
                Live Automated Proof-of-Concept Verification
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Executed {suiteResult.total * 2} live requests against the Express + SQLite backend
                comparing vulnerable baseline vs. remediated handlers.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
              <span className="font-mono tabular-nums">
                {suiteResult.passed}/{suiteResult.total} Verified Remediated
              </span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0D1321] text-xs font-medium text-slate-400">
                  <th className="py-2.5 px-6">Finding</th>
                  <th className="py-2.5 px-4">Before (Vulnerable)</th>
                  <th className="py-2.5 px-4">After (Remediated)</th>
                  <th className="py-2.5 px-6 text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {suiteResult.results.map((row) => (
                  <tr key={row.vulnId} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3 px-6 font-medium text-slate-100 whitespace-nowrap">
                      <span className="font-mono text-xs text-slate-400 mr-2">{row.vulnId}</span>
                      {row.title}
                    </td>
                    <td className="py-3 px-4 text-xs text-red-400">
                      <span className="font-mono tabular-nums font-semibold mr-2">
                        HTTP {row.before.statusCode}
                      </span>
                      <span>{row.before.verdictLabel}</span>
                    </td>
                    <td className="py-3 px-4 text-xs text-emerald-400">
                      <span className="font-mono tabular-nums font-semibold mr-2">
                        HTTP {row.after.statusCode}
                      </span>
                      <span>{row.after.verdictLabel}</span>
                    </td>
                    <td className="py-3 px-6 text-right text-xs font-semibold text-emerald-400 whitespace-nowrap">
                      {row.verifiedRemediated ? 'Confirmed Fixed' : 'Review Required'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Findings Register Table */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-5 border-b border-slate-800 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-50">Findings Register</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Select any vulnerability to open its full remediation report, code diff, and before/after
              HTTP evidence.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search
                className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by ID, OWASP, endpoint..."
                aria-label="Filter vulnerability findings"
                className="pl-9 pr-3 py-1.5 text-sm bg-[#090D16] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 w-60 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
              />
            </div>

            <div
              role="group"
              aria-label="Filter by severity"
              className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg"
            >
              {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  onClick={() => setSeverityFilter(level)}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    severityFilter === level
                      ? 'bg-slate-800 text-white shadow-xs'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {level}
                </button>
              ))}
            </div>
          </div>
        </div>

        {filteredFindings.length === 0 ? (
          <div className="py-12 px-6 text-center">
            <p className="text-sm font-medium text-slate-200">No findings match the current filter.</p>
            <p className="text-xs text-slate-400 mt-1">
              Clear your search text or switch severity back to All to inspect all {totalFindings}{' '}
              findings.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setSeverityFilter('All');
              }}
              className="mt-4 px-4 py-2 text-xs font-medium text-blue-300 bg-blue-950/60 border border-blue-900 hover:bg-blue-900/60 rounded-lg transition-colors"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0D1321] text-xs font-medium text-slate-400">
                  <th className="py-3 px-6">ID</th>
                  <th className="py-3 px-4">Vulnerability &amp; Endpoint</th>
                  <th className="py-3 px-4">OWASP Category</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4 text-right">CVSS</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-sm">
                {filteredFindings.map((finding) => {
                  const status = findingStatuses[finding.id] ?? 'remediated';
                  return (
                    <tr
                      key={finding.id}
                      onClick={() => onNavigate({ kind: 'report', vulnId: finding.id })}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer group"
                    >
                      <td className="py-3.5 px-6 font-mono text-xs font-medium text-slate-400 whitespace-nowrap">
                        {finding.id}
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="font-medium text-slate-100 group-hover:text-blue-400 transition-colors">
                          {finding.title}
                        </div>
                        <div className="mt-0.5 font-mono text-xs text-slate-400">
                          {finding.method} {finding.endpoint}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-300 whitespace-nowrap">
                        {finding.owasp}
                      </td>
                      <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                        <span className={severityTextClass(finding.severity)}>{finding.severity}</span>
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs font-semibold text-slate-200 whitespace-nowrap">
                        {finding.cvssScore}
                      </td>
                      <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                        <FindingStatusIndicator status={status} />
                      </td>
                      <td
                        className="py-3.5 px-6 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => onNavigate({ kind: 'lab', vulnId: finding.id })}
                            className="text-xs font-medium text-slate-400 hover:text-white transition-colors"
                          >
                            Test Live
                          </button>
                          <button
                            type="button"
                            onClick={() => onNavigate({ kind: 'report', vulnId: finding.id })}
                            className="inline-flex items-center gap-1 text-xs font-semibold text-blue-400 hover:text-blue-300 transition-colors"
                          >
                            <span>Report</span>
                            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Learn More — Progressive Repository Documentation Index */}
      <LearnMoreSection onNavigate={onNavigate} />
    </div>
  );
}
