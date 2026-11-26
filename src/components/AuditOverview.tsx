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
import { RiskMatrix } from './RiskMatrix';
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

const ARCH_IMAGE_PATH = '/src/assets/images/security_architecture_schematic_1795722366298.jpg';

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
  const completedFindings = VULNERABILITY_FINDINGS.filter((f) => {
    const s = findingStatuses[f.id] ?? 'remediated';
    return s === 'remediated' || s === 'verified';
  }).length;
  const openFindings = VULNERABILITY_FINDINGS.filter(
    (f) => (findingStatuses[f.id] ?? 'remediated') === 'open',
  ).length;
  const verifiedFindings = VULNERABILITY_FINDINGS.filter(
    (f) => (findingStatuses[f.id] ?? 'remediated') === 'verified',
  ).length;
  const completionPct = Math.round((completedFindings / totalFindings) * 100);

  return (
    <div className="space-y-10">
      {/* 2-Column Balanced Executive Summary Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        <div className="lg:col-span-7 flex flex-col justify-between bg-white border border-slate-200 rounded-xl p-6 sm:p-8">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span>Target: {AUDIT_METADATA.targetApp}</span>
              <span aria-hidden="true">·</span>
              <span>{AUDIT_METADATA.targetVersion}</span>
              <span aria-hidden="true">·</span>
              <span>{AUDIT_METADATA.auditDate}</span>
            </div>

            <h1 className="mt-3 text-2xl sm:text-3xl font-bold tracking-tight text-slate-950 leading-tight">
              Web Application Security Audit &amp; Remediation Report
            </h1>

            <p className="mt-3 text-sm sm:text-base text-slate-600 leading-relaxed max-w-2xl">
              End-to-end security assessment of a modern B2B invoicing platform. Six high-impact
              vulnerabilities were identified across SQL query handling, multi-tenant authorization,
              property allowlisting, output encoding, cryptographic session tokens, and server I/O
              boundaries—then remediated with verifiable before/after HTTP proof.
            </p>

            <div className="mt-5 text-xs text-slate-500 font-mono">
              {AUDIT_METADATA.stack}
            </div>
          </div>

          <div className="mt-7 pt-6 border-t border-slate-100 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate({ kind: 'lab', vulnId: 'VULN-01' })}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2"
            >
              <FlaskConical className="w-4 h-4" aria-hidden="true" />
              <span>Open Live Exploit Lab</span>
            </button>

            <button
              type="button"
              onClick={onRunVerificationSuite}
              disabled={suiteRunning}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
            >
              {suiteRunning ? (
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-4 h-4" aria-hidden="true" />
              )}
              <span>{suiteRunning ? 'Running 6 PoC Tests...' : 'Run Verification Suite'}</span>
            </button>
          </div>
        </div>

        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
          <div className="relative flex-1 min-h-[220px] bg-slate-50">
            {!imgFailed ? (
              <img
                src={ARCH_IMAGE_PATH}
                alt="Isometric schematic of web application security boundaries covering client browser, API validation layer, parameterized database vault, and confined file storage"
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="w-full h-full lg:h-full object-cover"
              />
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center p-8 text-center bg-gradient-to-br from-slate-50 to-slate-100">
                <Shield className="w-10 h-10 text-blue-700 mb-3" aria-hidden="true" />
                <div className="text-sm font-semibold text-slate-900">
                  Defense-in-Depth Trust Boundaries
                </div>
                <div className="text-xs text-slate-500 mt-1">
                  Client Browser · Express + Zod + Helmet · SQLite · Confined Storage
                </div>
              </div>
            )}
          </div>
          <div className="px-5 py-3.5 border-t border-slate-200 bg-white flex items-center justify-between text-xs text-slate-500">
            <span>Trust Boundary Architecture</span>
            <span className="font-mono text-slate-700">Client · API · DB · FS</span>
          </div>
        </div>
      </section>

      {/* 4-Column Full-Width Metric Strip */}
      <section
        aria-label="Audit key metrics"
        className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200"
      >
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Findings Audited</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-950">
            {totalFindings}
          </div>
          <div className="mt-1 text-xs text-slate-500">2 Critical · 3 High · 1 Medium</div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Remediation Progress</div>
          <div
            className={`mt-1.5 text-2xl font-bold font-mono tabular-nums ${
              completedFindings === totalFindings
                ? 'text-emerald-700'
                : completedFindings > 0
                  ? 'text-blue-700'
                  : 'text-red-700'
            }`}
          >
            {completedFindings} / {totalFindings}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {completionPct}% patched · {openFindings} open
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Highest CVSS 3.1 Score</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-red-700">9.8</div>
          <div className="mt-1 text-xs text-slate-500">VULN-01 SQL Injection (A03)</div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Live Backend Verification</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-950">
            {verifiedFindings} / {totalFindings}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {verifiedFindings === totalFindings
              ? 'All exploits confirmed blocked'
              : 'Run suite or lab to verify'}
          </div>
        </div>
      </section>

      {/* Interactive Audit Progress Slider */}
      <AuditProgressSlider findingStatuses={findingStatuses} onScrubStage={onScrubStage} />

      {/* 2x2 Exploitability vs Impact Risk Matrix */}
      <RiskMatrix findingStatuses={findingStatuses} onNavigate={onNavigate} />

      {/* Live Verification Suite Output (renders cleanly when executed or errored) */}
      {suiteError && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 rounded-xl p-4 text-sm text-red-800 flex items-center gap-2.5"
        >
          <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>{suiteError}</span>
        </div>
      )}

      {suiteResult && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-950">
                Live Automated Proof-of-Concept Verification
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Executed {suiteResult.total * 2} live requests against the Express + SQLite backend
                comparing vulnerable baseline vs. remediated handlers.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs font-medium text-emerald-700">
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
              <span className="font-mono tabular-nums">
                {suiteResult.passed}/{suiteResult.total} Verified Remediated
              </span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-6">Finding</th>
                  <th className="py-2.5 px-4">Before (Vulnerable)</th>
                  <th className="py-2.5 px-4">After (Remediated)</th>
                  <th className="py-2.5 px-6 text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {suiteResult.results.map((row) => (
                  <tr key={row.vulnId} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3 px-6 font-medium text-slate-900 whitespace-nowrap">
                      <span className="font-mono text-xs text-slate-500 mr-2">{row.vulnId}</span>
                      {row.title}
                    </td>
                    <td className="py-3 px-4 text-xs text-red-700">
                      <span className="font-mono tabular-nums font-semibold mr-2">
                        HTTP {row.before.statusCode}
                      </span>
                      <span>{row.before.verdictLabel}</span>
                    </td>
                    <td className="py-3 px-4 text-xs text-emerald-700">
                      <span className="font-mono tabular-nums font-semibold mr-2">
                        HTTP {row.after.statusCode}
                      </span>
                      <span>{row.after.verdictLabel}</span>
                    </td>
                    <td className="py-3 px-6 text-right text-xs font-semibold text-emerald-700 whitespace-nowrap">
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
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-6 py-5 border-b border-slate-200 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-950">Findings Register</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Select any vulnerability to open its full remediation report, code diff, and before/after
              HTTP evidence.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by ID, OWASP, endpoint..."
                aria-label="Filter vulnerability findings"
                className="pl-9 pr-3 py-1.5 text-sm bg-white border border-slate-300 rounded-lg text-slate-900 placeholder:text-slate-400 w-60 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
              />
            </div>

            <div
              role="group"
              aria-label="Filter by severity"
              className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
            >
              {(['All', 'Critical', 'High', 'Medium'] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  onClick={() => setSeverityFilter(level)}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    severityFilter === level
                      ? 'bg-white text-slate-950 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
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
            <p className="text-sm font-medium text-slate-800">No findings match the current filter.</p>
            <p className="text-xs text-slate-500 mt-1">
              Clear your search text or switch severity back to All to inspect all six findings.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setSeverityFilter('All');
              }}
              className="mt-4 px-4 py-2 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-lg transition-colors"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-3 px-6">ID</th>
                  <th className="py-3 px-4">Vulnerability &amp; Endpoint</th>
                  <th className="py-3 px-4">OWASP Category</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4 text-right">CVSS</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {filteredFindings.map((finding) => {
                  const status = findingStatuses[finding.id] ?? 'remediated';
                  return (
                    <tr
                      key={finding.id}
                      onClick={() => onNavigate({ kind: 'report', vulnId: finding.id })}
                      className="hover:bg-slate-50/90 transition-colors cursor-pointer group"
                    >
                      <td className="py-3.5 px-6 font-mono text-xs font-medium text-slate-600 whitespace-nowrap">
                        {finding.id}
                      </td>
                      <td className="py-3.5 px-4">
                        <div className="font-medium text-slate-950 group-hover:text-blue-700 transition-colors">
                          {finding.title}
                        </div>
                        <div className="mt-0.5 font-mono text-xs text-slate-500">
                          {finding.method} {finding.endpoint}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 whitespace-nowrap">
                        {finding.owasp}
                      </td>
                      <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                        <span className={severityTextClass(finding.severity)}>{finding.severity}</span>
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs font-semibold text-slate-800 whitespace-nowrap">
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
                            className="text-xs font-medium text-slate-600 hover:text-slate-950 transition-colors"
                          >
                            Test Live
                          </button>
                          <button
                            type="button"
                            onClick={() => onNavigate({ kind: 'report', vulnId: finding.id })}
                            className="inline-flex items-center gap-1 text-xs font-semibold text-blue-700 hover:text-blue-900 transition-colors"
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
    </div>
  );
}
