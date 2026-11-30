import { useState } from 'react';
import { ArrowRight, FlaskConical } from 'lucide-react';
import { VULNERABILITY_FINDINGS, type VulnerabilityFinding } from '../shared/auditCatalog';
import {
  severityTextClass,
  type FindingStatus,
  type WorkspaceView,
} from '../types/audit';
import { FindingStatusIndicator } from './StatusIndicator';

interface RiskMatrixProps {
  findingStatuses: Record<string, FindingStatus>;
  onNavigate: (next: WorkspaceView) => void;
}

interface ParsedCvssMetrics {
  av: string;
  ac: string;
  pr: string;
  ui: string;
  scope: string;
  c: string;
  i: string;
  a: string;
  exploitabilityScore: number;
  impactScore: number;
  highExploitability: boolean;
  highImpact: boolean;
}

/**
 * Computes CVSS v3.1 Exploitability (max 3.89) and Impact (max 6.05) subscores
 * directly from each finding's CVSS 3.1 vector string.
 */
function parseCvssSubscores(vector: string): ParsedCvssMetrics {
  const map: Record<string, string> = {};
  for (const part of vector.split('/')) {
    const [k, v] = part.split(':');
    if (k && v) map[k] = v;
  }

  const scopeChanged = map.S === 'C';
  const avWeight: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acWeight: Record<string, number> = { L: 0.77, H: 0.44 };
  const prWeight: Record<string, number> = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };
  const uiWeight: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaWeight: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

  const exploitability =
    8.22 *
    (avWeight[map.AV] ?? 0.85) *
    (acWeight[map.AC] ?? 0.77) *
    (prWeight[map.PR] ?? 0.62) *
    (uiWeight[map.UI] ?? 0.85);

  const iss =
    1 -
    (1 - (ciaWeight[map.C] ?? 0)) *
      (1 - (ciaWeight[map.I] ?? 0)) *
      (1 - (ciaWeight[map.A] ?? 0));

  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(Math.max(0, iss - 0.02), 15)
    : 6.42 * iss;

  const roundedExp = Math.round(exploitability * 100) / 100;
  const roundedImp = Math.round(Math.max(0, impact) * 100) / 100;

  return {
    av: map.AV ?? 'N',
    ac: map.AC ?? 'L',
    pr: map.PR ?? 'L',
    ui: map.UI ?? 'N',
    scope: map.S ?? 'U',
    c: map.C ?? 'N',
    i: map.I ?? 'N',
    a: map.A ?? 'N',
    exploitabilityScore: roundedExp,
    impactScore: roundedImp,
    highExploitability: roundedExp >= 2.8,
    highImpact: roundedImp >= 4.5,
  };
}

interface QuadrantDef {
  id: 'low-high' | 'high-high' | 'low-low' | 'high-low';
  title: string;
  subtitle: string;
  surfaceClass: string;
  match: (m: ParsedCvssMetrics) => boolean;
}

const QUADRANTS: QuadrantDef[] = [
  {
    id: 'low-high',
    title: 'Targeted High Impact',
    subtitle: 'Lower Exploitability · High Impact',
    surfaceClass: 'bg-amber-950/25 border-amber-900/50',
    match: (m) => !m.highExploitability && m.highImpact,
  },
  {
    id: 'high-high',
    title: 'Critical Priority',
    subtitle: 'High Exploitability · High Impact',
    surfaceClass: 'bg-red-950/30 border-red-900/55',
    match: (m) => m.highExploitability && m.highImpact,
  },
  {
    id: 'low-low',
    title: 'Contained Exposure',
    subtitle: 'Lower Exploitability · Moderate Impact',
    surfaceClass: 'bg-slate-950/55 border-slate-800',
    match: (m) => !m.highExploitability && !m.highImpact,
  },
  {
    id: 'high-low',
    title: 'Broad Surface Exposure',
    subtitle: 'High Exploitability · Moderate Impact',
    surfaceClass: 'bg-amber-950/20 border-amber-900/40',
    match: (m) => m.highExploitability && !m.highImpact,
  },
];

const METRIC_LABELS: Record<string, string> = {
  N: 'None / Network',
  L: 'Low',
  H: 'High',
  R: 'Required',
  U: 'Unchanged',
  C: 'Changed',
};

export function RiskMatrix({ findingStatuses, onNavigate }: RiskMatrixProps) {
  const [scopeFilter, setScopeFilter] = useState<'all' | 'open_only'>('all');
  const [selectedId, setSelectedId] = useState<string>(VULNERABILITY_FINDINGS[0].id);

  const enrichedFindings = VULNERABILITY_FINDINGS.map((finding) => ({
    finding,
    metrics: parseCvssSubscores(finding.cvssVector),
    status: findingStatuses[finding.id] ?? 'remediated',
  }));

  const visibleFindings =
    scopeFilter === 'open_only'
      ? enrichedFindings.filter((item) => item.status === 'open' || item.status === 'in_progress')
      : enrichedFindings;

  const selectedEntry =
    enrichedFindings.find((item) => item.finding.id === selectedId) ?? enrichedFindings[0];

  const renderFindingButton = (
    finding: VulnerabilityFinding,
    metrics: ParsedCvssMetrics,
    status: FindingStatus,
  ) => {
    const isSelected = selectedEntry.finding.id === finding.id;
    return (
      <button
        key={finding.id}
        type="button"
        onClick={() => setSelectedId(finding.id)}
        className={`w-full text-left px-3 py-2.5 rounded-lg border transition-colors ${
          isSelected
            ? 'bg-slate-900 border-blue-500 ring-1 ring-blue-500/30'
            : 'bg-[#0D1321] border-slate-800 hover:border-slate-600'
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-mono text-xs font-semibold text-slate-100 shrink-0">
              {finding.id}
            </span>
            <span className="text-xs font-medium text-slate-300 truncate">
              {finding.shortTitle}
            </span>
          </div>
          <FindingStatusIndicator status={status} compact />
        </div>
        <div className="mt-1 flex items-center justify-between gap-2 text-[11px] text-slate-400 font-mono tabular-nums">
          <span className={severityTextClass(finding.severity)}>{finding.severity}</span>
          <span>
            Exp {metrics.exploitabilityScore.toFixed(1)} · Imp {metrics.impactScore.toFixed(1)}
          </span>
        </div>
      </button>
    );
  };

  return (
    <section
      aria-label="Vulnerability risk matrix"
      className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header */}
      <div className="px-6 py-5 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-50">
            Risk Matrix: Exploitability vs. Impact
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Derived directly from each finding&apos;s CVSS v3.1 Exploitability and Impact
            subscores. Select any node to inspect metrics or jump to remediation.
          </p>
        </div>

        <div
          role="group"
          aria-label="Risk matrix scope"
          className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg self-start shrink-0"
        >
          <button
            type="button"
            onClick={() => setScopeFilter('all')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              scopeFilter === 'all'
                ? 'bg-slate-800 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            All Audited ({enrichedFindings.length})
          </button>
          <button
            type="button"
            onClick={() => setScopeFilter('open_only')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              scopeFilter === 'open_only'
                ? 'bg-slate-800 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            Unresolved Only (
            {
              enrichedFindings.filter(
                (i) => i.status === 'open' || i.status === 'in_progress',
              ).length
            }
            )
          </button>
        </div>
      </div>

      {/* Matrix + Detail Split */}
      <div className="p-6 grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: 2x2 Matrix with Y-Axis (Impact) and X-Axis (Exploitability) */}
        <div className="xl:col-span-8">
          <div className="flex gap-3">
            {/* Vertical Axis Label */}
            <div className="hidden sm:flex flex-col justify-between items-center py-6 w-6 shrink-0 select-none">
              <span className="text-[11px] font-medium text-slate-400 [writing-mode:vertical-rl] rotate-180 whitespace-nowrap">
                High Impact
              </span>
              <span className="text-[11px] font-semibold text-slate-200 [writing-mode:vertical-rl] rotate-180 whitespace-nowrap">
                Impact ↑
              </span>
              <span className="text-[11px] font-medium text-slate-400 [writing-mode:vertical-rl] rotate-180 whitespace-nowrap">
                Moderate Impact
              </span>
            </div>

            <div className="flex-1 min-w-0 space-y-3">
              {/* 2x2 Quadrant Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {QUADRANTS.map((quadrant) => {
                  const items = visibleFindings.filter((item) => quadrant.match(item.metrics));
                  return (
                    <div
                      key={quadrant.id}
                      className={`rounded-lg border p-4 min-h-[188px] flex flex-col justify-between gap-3 ${quadrant.surfaceClass}`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <h3 className="text-xs font-semibold text-slate-100">
                            {quadrant.title}
                          </h3>
                          <p className="text-[11px] text-slate-400 mt-0.5">{quadrant.subtitle}</p>
                        </div>
                        <span className="font-mono tabular-nums text-xs font-semibold text-slate-300">
                          {items.length}
                        </span>
                      </div>

                      {items.length === 0 ? (
                        <div className="flex-1 flex items-center justify-center py-4 text-xs text-slate-500 text-center">
                          {scopeFilter === 'open_only'
                            ? '0 unresolved findings in quadrant'
                            : 'No findings in this quadrant'}
                        </div>
                      ) : (
                        <div className="space-y-2 flex-1">
                          {items.map(({ finding, metrics, status }) =>
                            renderFindingButton(finding, metrics, status),
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Horizontal Axis Label */}
              <div className="grid grid-cols-2 items-center pt-1 text-[11px] text-slate-400 select-none">
                <div className="text-center font-medium">
                  Lower Exploitability (CVSS Exp &lt; 2.8)
                </div>
                <div className="text-center font-medium">
                  High Exploitability (CVSS Exp ≥ 2.8) →
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Selected Finding Risk Detail */}
        <aside className="xl:col-span-4 border border-slate-800 rounded-lg p-5 space-y-4 bg-[#0D1321]">
          <div>
            <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
              <span className="font-mono font-semibold text-slate-100">
                {selectedEntry.finding.id}
              </span>
              <FindingStatusIndicator status={selectedEntry.status} />
            </div>
            <h3 className="mt-1.5 text-sm font-semibold text-slate-50 leading-snug">
              {selectedEntry.finding.title}
            </h3>
            <div className="mt-1 text-xs text-slate-400">
              <span className={severityTextClass(selectedEntry.finding.severity)}>
                {selectedEntry.finding.severity}
              </span>
              <span className="mx-1.5" aria-hidden="true">
                ·
              </span>
              <span className="font-mono tabular-nums text-slate-200">
                CVSS {selectedEntry.finding.cvssScore}
              </span>
              <span className="mx-1.5" aria-hidden="true">
                ·
              </span>
              <span className="font-mono">{selectedEntry.finding.cwe}</span>
            </div>
          </div>

          {/* Subscore Bars */}
          <div className="space-y-3 pt-3 border-t border-slate-800">
            <div>
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300 font-medium">Exploitability Subscore</span>
                <span className="font-mono tabular-nums font-semibold text-slate-100">
                  {selectedEntry.metrics.exploitabilityScore.toFixed(2)} / 3.89
                </span>
              </div>
              <div className="mt-1.5 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-blue-500 rounded-full transition-all duration-150"
                  style={{
                    width: `${Math.min(100, (selectedEntry.metrics.exploitabilityScore / 3.89) * 100)}%`,
                  }}
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300 font-medium">Impact Subscore</span>
                <span className="font-mono tabular-nums font-semibold text-slate-100">
                  {selectedEntry.metrics.impactScore.toFixed(2)} / 6.05
                </span>
              </div>
              <div className="mt-1.5 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-red-500 rounded-full transition-all duration-150"
                  style={{
                    width: `${Math.min(100, (selectedEntry.metrics.impactScore / 6.05) * 100)}%`,
                  }}
                />
              </div>
            </div>
          </div>

          {/* Parsed Vector Breakdown */}
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 pt-3 border-t border-slate-800 text-xs">
            <div>
              <dt className="text-slate-400">Privileges Required</dt>
              <dd className="font-mono text-slate-100 font-medium">
                {selectedEntry.metrics.pr === 'N' ? 'None' : METRIC_LABELS[selectedEntry.metrics.pr]}
              </dd>
            </div>
            <div>
              <dt className="text-slate-400">User Interaction</dt>
              <dd className="font-mono text-slate-100 font-medium">
                {selectedEntry.metrics.ui === 'N' ? 'None' : 'Required'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-400">CIA Impact</dt>
              <dd className="font-mono text-slate-100 font-medium">
                C:{selectedEntry.metrics.c} / I:{selectedEntry.metrics.i} / A:
                {selectedEntry.metrics.a}
              </dd>
            </div>
            <div>
              <dt className="text-slate-400">Scope</dt>
              <dd className="font-mono text-slate-100 font-medium">
                {METRIC_LABELS[selectedEntry.metrics.scope]}
              </dd>
            </div>
          </dl>

          <div className="pt-3 border-t border-slate-800 flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate({ kind: 'report', vulnId: selectedEntry.finding.id })}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap"
            >
              <span>Open Report</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate({ kind: 'lab', vulnId: selectedEntry.finding.id })}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-200 bg-slate-900 border border-slate-700 hover:bg-slate-800 hover:text-white rounded-lg transition-colors whitespace-nowrap"
            >
              <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Test Live</span>
            </button>
          </div>
        </aside>
      </div>
    </section>
  );
}
