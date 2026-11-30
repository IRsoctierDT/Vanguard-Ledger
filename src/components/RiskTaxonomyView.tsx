import { useMemo, useState } from 'react';
import {
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from 'recharts';
import { ArrowRight, FlaskConical, RotateCcw } from 'lucide-react';
import {
  VULNERABILITY_FINDINGS,
  type Severity,
  type VulnerabilityFinding,
} from '../shared/auditCatalog';
import {
  severityTextClass,
  type FindingStatus,
  type WorkspaceView,
} from '../types/audit';
import { FindingStatusIndicator } from './StatusIndicator';

interface RiskTaxonomyViewProps {
  findingStatuses: Record<string, FindingStatus>;
  onNavigate: (next: WorkspaceView) => void;
}

type ThreatVectorFilter = 'all' | 'owasp_top10' | 'api_top10';

interface TaxonomyMapping {
  owaspCode: string;
  owaspCategory: string;
  apiCode: string | null;
  apiCategory: string | null;
  trustBoundary: string;
  primaryVector: 'Web & Core Stack' | 'API Security' | 'Dual Web + API';
}

const TAXONOMY_METADATA: Record<string, TaxonomyMapping> = {
  'VULN-01': {
    owaspCode: 'A05:2025',
    owaspCategory: 'Injection',
    apiCode: null,
    apiCategory: null,
    trustBoundary: 'API → SQLite Database',
    primaryVector: 'Web & Core Stack',
  },
  'VULN-02': {
    owaspCode: 'A01:2025',
    owaspCategory: 'Broken Access Control',
    apiCode: 'API1',
    apiCategory: 'Broken Object Level Authorization (BOLA)',
    trustBoundary: 'Session → Tenant Data',
    primaryVector: 'Dual Web + API',
  },
  'VULN-03': {
    owaspCode: 'A06:2025',
    owaspCategory: 'Insecure Design',
    apiCode: 'API3',
    apiCategory: 'Broken Object Property Level Authorization (BOPLA)',
    trustBoundary: 'Client Payload → Domain Model',
    primaryVector: 'API Security',
  },
  'VULN-04': {
    owaspCode: 'A05:2025',
    owaspCategory: 'Injection (Stored XSS)',
    apiCode: null,
    apiCategory: null,
    trustBoundary: 'Stored Data → Client DOM',
    primaryVector: 'Web & Core Stack',
  },
  'VULN-05': {
    owaspCode: 'A07 / A04:2025',
    owaspCategory: 'Auth & Cryptographic Failures',
    apiCode: 'API2',
    apiCategory: 'Broken Authentication',
    trustBoundary: 'Auth Layer → Identity',
    primaryVector: 'Dual Web + API',
  },
  'VULN-06': {
    owaspCode: 'A01:2025',
    owaspCategory: 'Broken Access Control (SSRF & Traversal)',
    apiCode: 'API7',
    apiCategory: 'Server-Side Request Forgery (SSRF)',
    trustBoundary: 'API → Filesystem & Network',
    primaryVector: 'Dual Web + API',
  },
  'VULN-07': {
    owaspCode: 'A02:2025',
    owaspCategory: 'Security Misconfiguration',
    apiCode: 'API8 / API9',
    apiCategory: 'Security Misconfiguration & Improper Inventory',
    trustBoundary: 'Browser Origin → API Edge',
    primaryVector: 'Dual Web + API',
  },
  'VULN-08': {
    owaspCode: 'A03 / A08:2025',
    owaspCategory: 'Supply Chain & Data Integrity Failures',
    apiCode: 'API10',
    apiCategory: 'Unsafe Consumption of APIs',
    trustBoundary: 'External Webhook / Package → Billing',
    primaryVector: 'Dual Web + API',
  },
  'VULN-09': {
    owaspCode: 'A09:2025',
    owaspCategory: 'Security Logging & Alerting Failures',
    apiCode: 'API4',
    apiCategory: 'Unrestricted Resource Consumption',
    trustBoundary: 'Auth Ingress → SIEM & Audit Log',
    primaryVector: 'Dual Web + API',
  },
  'VULN-10': {
    owaspCode: 'A10:2025',
    owaspCategory: 'Mishandling of Exceptional Conditions',
    apiCode: 'API6',
    apiCategory: 'Unrestricted Access to Sensitive Business Flows',
    trustBoundary: 'Approval Dependency → Ledger State',
    primaryVector: 'API Security',
  },
};

const SEVERITY_COLORS: Record<Severity, string> = {
  Critical: '#F87171',
  High: '#FBBF24',
  Medium: '#60A5FA',
  Low: '#94A3B8',
};

interface TaxonomyPoint {
  id: string;
  finding: VulnerabilityFinding;
  taxonomy: TaxonomyMapping;
  status: FindingStatus;
  exploitability: number;
  impact: number;
  plotX: number;
  plotY: number;
  cvssBase: number;
  color: string;
  nodeLabel: string;
}

function computeCvssSubscores(vector: string): { exploitability: number; impact: number } {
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

  return {
    exploitability: Math.round(exploitability * 100) / 100,
    impact: Math.round(Math.max(0, impact) * 100) / 100,
  };
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: TaxonomyPoint }>;
}

function TaxonomyScatterTooltip({ active, payload }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0].payload;

  return (
    <div className="bg-[#0D1321] border border-slate-700 rounded-lg px-3.5 py-3 text-xs shadow-xl max-w-[270px] space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono font-semibold text-slate-100">{pt.finding.id}</span>
        <span className={severityTextClass(pt.finding.severity)}>
          {pt.finding.severity} · {pt.finding.cvssScore}
        </span>
      </div>
      <div className="font-medium text-slate-100 leading-snug">{pt.finding.shortTitle}</div>
      <div className="text-[11px] text-slate-400 space-y-0.5 pt-1 border-t border-slate-800">
        <div>
          OWASP 2025: <span className="text-slate-200 font-mono">{pt.taxonomy.owaspCode}</span>
        </div>
        <div>
          API Top 10:{' '}
          <span className="text-slate-200 font-mono">
            {pt.taxonomy.apiCode ?? 'Web / Core Stack'}
          </span>
        </div>
        <div className="font-mono tabular-nums text-slate-300 pt-0.5">
          Exp {pt.exploitability.toFixed(2)} · Imp {pt.impact.toFixed(2)}
        </div>
      </div>
    </div>
  );
}

interface CustomDotProps {
  cx?: number;
  cy?: number;
  payload?: TaxonomyPoint;
  selectedId: string;
  onSelect: (id: string) => void;
}

function TaxonomyScatterNode({ cx, cy, payload, selectedId, onSelect }: CustomDotProps) {
  if (typeof cx !== 'number' || typeof cy !== 'number' || !payload) return null;
  const isSelected = payload.id === selectedId;
  const radius = Math.max(7, Math.min(13, 4 + payload.cvssBase * 0.85));
  const labelOnLeft = payload.plotX > 3.55;

  return (
    <g
      onClick={() => onSelect(payload.id)}
      className="cursor-pointer focus:outline-none"
      role="button"
      tabIndex={0}
      aria-label={`${payload.finding.id}: ${payload.finding.shortTitle}, CVSS ${payload.finding.cvssScore}`}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(payload.id);
        }
      }}
    >
      {isSelected && (
        <circle
          cx={cx}
          cy={cy}
          r={radius + 5}
          fill="none"
          stroke="#60A5FA"
          strokeWidth={2}
          strokeOpacity={0.9}
        />
      )}
      <circle
        cx={cx}
        cy={cy}
        r={radius}
        fill={payload.color}
        fillOpacity={isSelected ? 1 : 0.88}
        stroke={isSelected ? '#F8FAFC' : '#090D16'}
        strokeWidth={isSelected ? 2 : 1.75}
      />
      <text
        x={labelOnLeft ? cx - radius - 6 : cx + radius + 6}
        y={cy + 4}
        textAnchor={labelOnLeft ? 'end' : 'start'}
        fill={isSelected ? '#F8FAFC' : '#CBD5E1'}
        fontSize={11}
        fontWeight={isSelected ? 600 : 500}
        fontFamily="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
        className="select-none pointer-events-none"
      >
        {payload.nodeLabel}
      </text>
    </g>
  );
}

export function RiskTaxonomyView({ findingStatuses, onNavigate }: RiskTaxonomyViewProps) {
  const [vectorFilter, setVectorFilter] = useState<ThreatVectorFilter>('all');
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All');
  const [selectedId, setSelectedId] = useState<string>(VULNERABILITY_FINDINGS[0].id);

  const allPoints: TaxonomyPoint[] = useMemo(() => {
    const coordCount = new Map<string, number>();

    return VULNERABILITY_FINDINGS.map((finding) => {
      const taxonomy = TAXONOMY_METADATA[finding.id] ?? {
        owaspCode: 'OWASP 2025',
        owaspCategory: finding.owasp,
        apiCode: null,
        apiCategory: null,
        trustBoundary: 'Application Edge',
        primaryVector: 'Web & Core Stack' as const,
      };
      const { exploitability, impact } = computeCvssSubscores(finding.cvssVector);
      const key = `${exploitability.toFixed(2)}:${impact.toFixed(2)}`;
      const seen = coordCount.get(key) ?? 0;
      coordCount.set(key, seen + 1);

      // Deterministic small offset only when two findings share exact CVSS coordinates
      const offsetX = seen === 0 ? 0 : seen % 2 === 1 ? 0.12 : -0.12;
      const offsetY = seen === 0 ? 0 : seen % 2 === 1 ? -0.18 : 0.18;

      const nodeLabel =
        vectorFilter === 'api_top10'
          ? (taxonomy.apiCode ?? finding.id)
          : vectorFilter === 'owasp_top10'
            ? taxonomy.owaspCode.replace(':2025', '')
            : finding.id;

      return {
        id: finding.id,
        finding,
        taxonomy,
        status: findingStatuses[finding.id] ?? 'remediated',
        exploitability,
        impact,
        plotX: Math.round((exploitability + offsetX) * 100) / 100,
        plotY: Math.round((impact + offsetY) * 100) / 100,
        cvssBase: Number.parseFloat(finding.cvssScore),
        color: SEVERITY_COLORS[finding.severity],
        nodeLabel,
      };
    });
  }, [findingStatuses, vectorFilter]);

  const filteredPoints = useMemo(() => {
    return allPoints.filter((pt) => {
      if (vectorFilter === 'api_top10' && !pt.taxonomy.apiCode) {
        return false;
      }
      if (vectorFilter === 'owasp_top10' && pt.taxonomy.primaryVector === 'API Security') {
        return false;
      }
      if (severityFilter !== 'All' && pt.finding.severity !== severityFilter) {
        return false;
      }
      return true;
    });
  }, [allPoints, vectorFilter, severityFilter]);

  const selectedPoint =
    filteredPoints.find((p) => p.id === selectedId) ??
    filteredPoints[0] ??
    allPoints[0];

  const owaspWebCount = allPoints.filter(
    (pt) => pt.taxonomy.primaryVector !== 'API Security',
  ).length;
  const apiTop10Count = allPoints.filter((pt) => Boolean(pt.taxonomy.apiCode)).length;
  const meanExp =
    filteredPoints.length > 0
      ? (
          filteredPoints.reduce((acc, p) => acc + p.exploitability, 0) / filteredPoints.length
        ).toFixed(2)
      : '0.00';
  const meanImp =
    filteredPoints.length > 0
      ? (
          filteredPoints.reduce((acc, p) => acc + p.impact, 0) / filteredPoints.length
        ).toFixed(2)
      : '0.00';

  const handleResetFilters = () => {
    setVectorFilter('all');
    setSeverityFilter('All');
  };

  return (
    <div className="space-y-8">
      {/* Page Header & Threat Vector Filter Bar */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-6 sm:p-7 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>OWASP Top 10 (2025)</span>
              <span aria-hidden="true">·</span>
              <span>OWASP API Security Top 10 (2025)</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums text-slate-200">
                {filteredPoints.length} of {allPoints.length} mapped
              </span>
            </div>
            <h1 className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight text-slate-50">
              Risk Taxonomy Scatter Plot
            </h1>
            <p className="mt-1.5 text-sm text-slate-300 max-w-2xl leading-relaxed">
              Interactive threat-vector map plotting all ten audited vulnerability classes by CVSS
              v3.1 Exploitability and Impact subscores. Switch frameworks to compare web-application
              OWASP Top 10 vectors against API Security Top 10 attack surfaces.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-6 text-xs text-slate-400 font-mono tabular-nums shrink-0">
            <div>
              <div className="text-[11px] font-sans text-slate-400">Mean Exploitability</div>
              <div className="mt-0.5 text-lg font-bold text-slate-50">{meanExp}</div>
            </div>
            <div className="h-8 w-px bg-slate-800" aria-hidden="true" />
            <div>
              <div className="text-[11px] font-sans text-slate-400">Mean Impact</div>
              <div className="mt-0.5 text-lg font-bold text-slate-50">{meanImp}</div>
            </div>
          </div>
        </div>

        {/* Threat Vector & Severity Controls */}
        <div className="pt-5 border-t border-slate-800 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-xs font-medium text-slate-400">Threat Vector:</span>
            <div
              role="group"
              aria-label="Filter by threat vector framework"
              className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg"
            >
              <button
                type="button"
                onClick={() => setVectorFilter('all')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  vectorFilter === 'all'
                    ? 'bg-slate-800 text-white shadow-xs'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                All Threat Vectors ({allPoints.length})
              </button>
              <button
                type="button"
                onClick={() => setVectorFilter('owasp_top10')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  vectorFilter === 'owasp_top10'
                    ? 'bg-slate-800 text-white shadow-xs'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                OWASP Top 10 ({owaspWebCount})
              </button>
              <button
                type="button"
                onClick={() => setVectorFilter('api_top10')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  vectorFilter === 'api_top10'
                    ? 'bg-slate-800 text-white shadow-xs'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                API Security Top 10 ({apiTop10Count})
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span className="text-xs font-medium text-slate-400">Severity:</span>
            <div
              role="group"
              aria-label="Filter scatter plot by severity"
              className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg"
            >
              {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((level) => (
                <button
                  key={level}
                  type="button"
                  onClick={() => setSeverityFilter(level)}
                  className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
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
      </section>

      {/* Main Split: Dynamic Scatter Plot + Active Node Inspector */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        {/* Scatter Plot Panel */}
        <div className="xl:col-span-8 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-50">
                Exploitability vs. Impact Dispersion
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Bubble radius scales with CVSS 3.1 base score. Click any plotted node to inspect
                taxonomy details.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
              {(['Critical', 'High', 'Medium', 'Low'] as Severity[]).map((sev) => (
                <span key={sev} className="inline-flex items-center gap-1.5">
                  <span
                    className="w-2.5 h-2.5 rounded-full"
                    style={{ backgroundColor: SEVERITY_COLORS[sev] }}
                    aria-hidden="true"
                  />
                  <span>{sev}</span>
                </span>
              ))}
            </div>
          </div>

          <div className="p-4 sm:p-6 flex-1 min-h-[420px] flex flex-col justify-center">
            {filteredPoints.length === 0 ? (
              <div className="py-16 text-center space-y-3">
                <p className="text-sm font-medium text-slate-200">
                  No vulnerability classes match this threat vector and severity combination.
                </p>
                <p className="text-xs text-slate-400">
                  Reset filters to restore all ten OWASP Top 10 and API Security classes.
                </p>
                <button
                  type="button"
                  onClick={handleResetFilters}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-blue-300 bg-blue-950/60 border border-blue-900 hover:bg-blue-900/60 rounded-lg transition-colors"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Reset Filters</span>
                </button>
              </div>
            ) : (
              <div className="w-full h-[380px]">
                <ResponsiveContainer width="100%" height="100%">
                  <ScatterChart margin={{ top: 20, right: 44, bottom: 28, left: 12 }}>
                    <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" />
                    <XAxis
                      type="number"
                      dataKey="plotX"
                      name="Exploitability"
                      domain={[1.2, 4.2]}
                      ticks={[1.5, 2.0, 2.5, 2.8, 3.5, 4.0]}
                      tick={{ fill: '#94A3B8', fontSize: 11 }}
                      stroke="#334155"
                      label={{
                        value: 'CVSS 3.1 Exploitability Subscore →',
                        position: 'insideBottom',
                        offset: -16,
                        fill: '#94A3B8',
                        fontSize: 11,
                      }}
                    />
                    <YAxis
                      type="number"
                      dataKey="plotY"
                      name="Impact"
                      domain={[0.8, 6.4]}
                      ticks={[1.0, 2.0, 3.0, 4.5, 5.5, 6.0]}
                      tick={{ fill: '#94A3B8', fontSize: 11 }}
                      stroke="#334155"
                      label={{
                        value: 'Impact Subscore ↑',
                        angle: -90,
                        position: 'insideLeft',
                        offset: 4,
                        fill: '#94A3B8',
                        fontSize: 11,
                      }}
                    />
                    <ZAxis type="number" dataKey="cvssBase" range={[140, 420]} />
                    <ReferenceLine
                      x={2.8}
                      stroke="#475569"
                      strokeDasharray="4 4"
                      label={{
                        value: 'High Exp (2.8)',
                        position: 'top',
                        fill: '#64748B',
                        fontSize: 10,
                      }}
                    />
                    <ReferenceLine
                      y={4.5}
                      stroke="#475569"
                      strokeDasharray="4 4"
                      label={{
                        value: 'High Impact (4.5)',
                        position: 'insideTopRight',
                        fill: '#64748B',
                        fontSize: 10,
                      }}
                    />
                    <Tooltip
                      cursor={{ strokeDasharray: '3 3', stroke: '#475569' }}
                      content={<TaxonomyScatterTooltip />}
                    />
                    <Scatter
                      name="Vulnerability Classes"
                      data={filteredPoints}
                      isAnimationActive={false}
                      shape={(props: unknown) => {
                        const dotProps = props as {
                          cx?: number;
                          cy?: number;
                          payload?: TaxonomyPoint;
                        };
                        return (
                          <TaxonomyScatterNode
                            cx={dotProps.cx}
                            cy={dotProps.cy}
                            payload={dotProps.payload}
                            selectedId={selectedPoint.id}
                            onSelect={setSelectedId}
                          />
                        );
                      }}
                    />
                  </ScatterChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>

        {/* Selected Class Inspector Panel */}
        <aside className="xl:col-span-4 bg-[#111827] border border-slate-800 rounded-xl p-6 flex flex-col justify-between gap-5">
          <div className="space-y-4">
            <div>
              <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
                <span className="font-mono font-semibold text-slate-100">
                  {selectedPoint.finding.id}
                </span>
                <FindingStatusIndicator status={selectedPoint.status} />
              </div>
              <h2 className="mt-2 text-lg font-semibold text-slate-50 leading-snug">
                {selectedPoint.finding.title}
              </h2>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className={severityTextClass(selectedPoint.finding.severity)}>
                  {selectedPoint.finding.severity}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-slate-200">
                  CVSS {selectedPoint.finding.cvssScore}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">{selectedPoint.finding.cwe}</span>
              </div>
            </div>

            <p className="text-xs sm:text-[13px] text-slate-300 leading-relaxed">
              {selectedPoint.finding.summary}
            </p>

            {/* Framework Taxonomy Mapping */}
            <dl className="pt-4 border-t border-slate-800 space-y-3 text-xs">
              <div>
                <dt className="text-slate-400">OWASP Top 10 (2025)</dt>
                <dd className="mt-0.5 font-medium text-slate-100">
                  <span className="font-mono text-blue-400 mr-1.5">
                    {selectedPoint.taxonomy.owaspCode}
                  </span>
                  {selectedPoint.taxonomy.owaspCategory}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">OWASP API Security Top 10</dt>
                <dd className="mt-0.5 font-medium text-slate-100">
                  {selectedPoint.taxonomy.apiCode ? (
                    <>
                      <span className="font-mono text-emerald-400 mr-1.5">
                        {selectedPoint.taxonomy.apiCode}
                      </span>
                      {selectedPoint.taxonomy.apiCategory}
                    </>
                  ) : (
                    <span className="text-slate-400">Web / Application Layer Primary</span>
                  )}
                </dd>
              </div>
              <div className="grid grid-cols-2 gap-3 pt-1">
                <div>
                  <dt className="text-slate-400">Trust Boundary</dt>
                  <dd className="mt-0.5 text-slate-200 font-medium">
                    {selectedPoint.taxonomy.trustBoundary}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Affected Endpoint</dt>
                  <dd className="mt-0.5 font-mono text-[11px] text-slate-200 truncate">
                    {selectedPoint.finding.method} {selectedPoint.finding.endpoint}
                  </dd>
                </div>
              </div>
            </dl>

            {/* Subscore Bars */}
            <div className="pt-4 border-t border-slate-800 space-y-3">
              <div>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-medium">Exploitability Subscore</span>
                  <span className="font-mono tabular-nums font-semibold text-slate-100">
                    {selectedPoint.exploitability.toFixed(2)} / 3.89
                  </span>
                </div>
                <div className="mt-1.5 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-500 rounded-full transition-all duration-150"
                    style={{
                      width: `${Math.min(100, (selectedPoint.exploitability / 3.89) * 100)}%`,
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-medium">Impact Subscore</span>
                  <span className="font-mono tabular-nums font-semibold text-slate-100">
                    {selectedPoint.impact.toFixed(2)} / 6.05
                  </span>
                </div>
                <div className="mt-1.5 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-red-500 rounded-full transition-all duration-150"
                    style={{
                      width: `${Math.min(100, (selectedPoint.impact / 6.05) * 100)}%`,
                    }}
                  />
                </div>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800 flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate({ kind: 'report', vulnId: selectedPoint.finding.id })}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap"
            >
              <span>Open Full Report</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate({ kind: 'lab', vulnId: selectedPoint.finding.id })}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-200 bg-slate-900 border border-slate-700 hover:bg-slate-800 hover:text-white rounded-lg transition-colors whitespace-nowrap"
            >
              <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Test Live</span>
            </button>
          </div>
        </aside>
      </section>

      {/* Synchronized Taxonomy Classification Table */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-50">
              Complete Threat Vector Matrix
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Select any row to highlight its coordinate on the scatter plot above.
            </p>
          </div>
          <span className="font-mono tabular-nums text-xs text-slate-400">
            Showing {filteredPoints.length} of {allPoints.length} classes
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0D1321] text-xs font-medium text-slate-400">
                <th className="py-3 px-6">ID</th>
                <th className="py-3 px-4">Vulnerability Class</th>
                <th className="py-3 px-4">OWASP Top 10 (2025)</th>
                <th className="py-3 px-4">API Security Top 10</th>
                <th className="py-3 px-4 text-right">Exp / Imp</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-sm">
              {filteredPoints.map((pt) => {
                const isSelected = pt.id === selectedPoint.id;
                return (
                  <tr
                    key={pt.id}
                    onClick={() => setSelectedId(pt.id)}
                    className={`transition-colors cursor-pointer ${
                      isSelected ? 'bg-slate-800/65' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-3 px-6 font-mono text-xs font-semibold text-slate-200 whitespace-nowrap">
                      {pt.id}
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100">{pt.finding.shortTitle}</div>
                      <div className="text-xs text-slate-400">{pt.taxonomy.trustBoundary}</div>
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-300 whitespace-nowrap">
                      <span className="font-mono text-blue-400 mr-1.5">{pt.taxonomy.owaspCode}</span>
                      <span>{pt.taxonomy.owaspCategory}</span>
                    </td>
                    <td className="py-3 px-4 text-xs whitespace-nowrap">
                      {pt.taxonomy.apiCode ? (
                        <span className="text-slate-300">
                          <span className="font-mono text-emerald-400 mr-1.5">
                            {pt.taxonomy.apiCode}
                          </span>
                          {pt.taxonomy.apiCategory}
                        </span>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-300 whitespace-nowrap">
                      {pt.exploitability.toFixed(2)} / {pt.impact.toFixed(2)}
                    </td>
                    <td className="py-3 px-4 text-xs whitespace-nowrap">
                      <span className={severityTextClass(pt.finding.severity)}>
                        {pt.finding.severity}
                      </span>
                    </td>
                    <td
                      className="py-3 px-6 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onNavigate({ kind: 'lab', vulnId: pt.id })}
                          className="text-xs font-medium text-slate-400 hover:text-white transition-colors"
                        >
                          Lab
                        </button>
                        <button
                          type="button"
                          onClick={() => onNavigate({ kind: 'report', vulnId: pt.id })}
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
      </section>
    </div>
  );
}
