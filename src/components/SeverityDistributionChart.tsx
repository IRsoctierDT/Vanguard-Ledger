import { useState } from 'react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { VULNERABILITY_FINDINGS, type Severity } from '../shared/auditCatalog';
import type { FindingStatus } from '../types/audit';

interface SeverityDistributionChartProps {
  findingStatuses: Record<string, FindingStatus>;
  activeSeverityFilter: 'All' | Severity;
  onSelectSeverityFilter: (severity: 'All' | Severity) => void;
}

type RiskLevel = 'Critical' | 'High' | 'Medium' | 'Low';

interface SeverityDatum {
  name: RiskLevel;
  count: number;
  percentage: number;
  color: string;
  textClass: string;
  findingIds: string[];
}

const RISK_LEVELS: { level: RiskLevel; color: string; textClass: string }[] = [
  { level: 'Critical', color: '#F87171', textClass: 'text-red-400' },
  { level: 'High', color: '#FBBF24', textClass: 'text-amber-400' },
  { level: 'Medium', color: '#60A5FA', textClass: 'text-blue-400' },
  { level: 'Low', color: '#94A3B8', textClass: 'text-slate-400' },
];

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: SeverityDatum }>;
}

function SeverityTooltip({ active, payload }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const datum = payload[0].payload;

  return (
    <div className="bg-[#0D1321] border border-slate-700 rounded-lg px-3.5 py-2.5 text-xs shadow-xl space-y-1">
      <div className="flex items-center gap-2 font-semibold text-slate-50">
        <span
          className="w-2.5 h-2.5 rounded-full shrink-0"
          style={{ backgroundColor: datum.color }}
          aria-hidden="true"
        />
        <span>{datum.name} Severity</span>
      </div>
      <div className="font-mono tabular-nums text-slate-300">
        {datum.count} {datum.count === 1 ? 'finding' : 'findings'} ({datum.percentage}%)
      </div>
      {datum.findingIds.length > 0 && (
        <div className="font-mono text-[11px] text-slate-400 pt-0.5">
          {datum.findingIds.join(' · ')}
        </div>
      )}
    </div>
  );
}

export function SeverityDistributionChart({
  findingStatuses,
  activeSeverityFilter,
  onSelectSeverityFilter,
}: SeverityDistributionChartProps) {
  const [scope, setScope] = useState<'all' | 'unresolved'>('all');

  const scopedFindings =
    scope === 'unresolved'
      ? VULNERABILITY_FINDINGS.filter((f) => {
          const s = findingStatuses[f.id] ?? 'remediated';
          return s === 'open' || s === 'in_progress';
        })
      : VULNERABILITY_FINDINGS;

  const totalCount = scopedFindings.length;

  const distribution: SeverityDatum[] = RISK_LEVELS.map(({ level, color, textClass }) => {
    const matches = scopedFindings.filter((f) => (f.severity as string) === level);
    const count = matches.length;
    const percentage = totalCount > 0 ? Math.round((count / totalCount) * 100) : 0;
    return {
      name: level,
      count,
      percentage,
      color,
      textClass,
      findingIds: matches.map((m) => m.id),
    };
  });

  const chartSlices = distribution.filter((d) => d.count > 0);

  const handleToggleLevel = (level: RiskLevel) => {
    if (activeSeverityFilter === level) {
      onSelectSeverityFilter('All');
    } else {
      onSelectSeverityFilter(level);
    }
  };

  return (
    <section
      aria-label="Vulnerability Severity Distribution"
      className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden"
    >
      <div className="px-6 py-5 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-50">
            Vulnerability Severity Distribution
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Breakdown of audited findings by risk tier (Critical, High, Medium, Low). Click a
            severity slice or row to filter the Findings Register below.
          </p>
        </div>

        <div
          role="group"
          aria-label="Severity chart scope"
          className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg self-start shrink-0"
        >
          <button
            type="button"
            onClick={() => setScope('all')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              scope === 'all'
                ? 'bg-slate-800 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            All Audited ({VULNERABILITY_FINDINGS.length})
          </button>
          <button
            type="button"
            onClick={() => setScope('unresolved')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              scope === 'unresolved'
                ? 'bg-slate-800 text-white shadow-xs'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            Unresolved Only (
            {
              VULNERABILITY_FINDINGS.filter((f) => {
                const s = findingStatuses[f.id] ?? 'remediated';
                return s === 'open' || s === 'in_progress';
              }).length
            }
            )
          </button>
        </div>
      </div>

      <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
        {/* Left: Recharts Donut / Pie Visualization */}
        <div className="lg:col-span-5 relative h-[250px] flex items-center justify-center">
          {chartSlices.length === 0 ? (
            <div className="text-center space-y-1.5 px-4">
              <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">0</div>
              <div className="text-xs font-medium text-slate-200">
                No unresolved vulnerabilities
              </div>
              <p className="text-xs text-slate-400">
                Scrub the Audit Progress Slider left to inspect open risk distribution.
              </p>
            </div>
          ) : (
            <>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartSlices}
                    dataKey="count"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={64}
                    outerRadius={98}
                    paddingAngle={3}
                    stroke="#111827"
                    strokeWidth={3}
                    isAnimationActive={false}
                    onClick={(_data, index) => {
                      const slice = chartSlices[index];
                      if (slice) handleToggleLevel(slice.name);
                    }}
                    className="cursor-pointer focus:outline-none"
                  >
                    {chartSlices.map((entry) => {
                      const isDimmed =
                        activeSeverityFilter !== 'All' && activeSeverityFilter !== entry.name;
                      return (
                        <Cell
                          key={entry.name}
                          fill={entry.color}
                          fillOpacity={isDimmed ? 0.3 : 1}
                        />
                      );
                    })}
                  </Pie>
                  <Tooltip content={<SeverityTooltip />} />
                </PieChart>
              </ResponsiveContainer>

              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-2xl font-bold font-mono tabular-nums text-slate-50 leading-none">
                  {totalCount}
                </span>
                <span className="mt-1 text-[11px] font-medium text-slate-400">
                  {scope === 'unresolved' ? 'Unresolved' : 'Total Findings'}
                </span>
              </div>
            </>
          )}
        </div>

        {/* Right: Structured 4-Tier Risk Breakdown */}
        <div className="lg:col-span-7 space-y-2.5">
          {distribution.map((item) => {
            const isInteractive = item.count > 0 || activeSeverityFilter === item.name;
            const isSelected = activeSeverityFilter === item.name;
            return (
              <button
                key={item.name}
                type="button"
                disabled={!isInteractive}
                onClick={() => handleToggleLevel(item.name)}
                className={`w-full text-left px-4 py-3 rounded-lg border transition-colors ${
                  isSelected
                    ? 'bg-slate-900 border-blue-500 ring-1 ring-blue-500/25'
                    : isInteractive
                      ? 'bg-[#0D1321] border-slate-800 hover:border-slate-700'
                      : 'bg-[#0D1321]/60 border-slate-800/70 opacity-75 cursor-default'
                }`}
              >
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span
                      className="w-2.5 h-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: item.color }}
                      aria-hidden="true"
                    />
                    <span className={`text-sm font-semibold ${item.textClass}`}>{item.name}</span>
                    {item.findingIds.length > 0 && (
                      <span className="hidden sm:inline font-mono text-xs text-slate-400 truncate">
                        {item.findingIds.join(' · ')}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-3 font-mono tabular-nums text-xs shrink-0">
                    <span className="text-slate-100 font-semibold">
                      {item.count} {item.count === 1 ? 'finding' : 'findings'}
                    </span>
                    <span className="text-slate-400 w-10 text-right">{item.percentage}%</span>
                  </div>
                </div>

                <div className="mt-2 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-200"
                    style={{
                      width: `${item.percentage}%`,
                      backgroundColor: item.color,
                    }}
                  />
                </div>
              </button>
            );
          })}

          {activeSeverityFilter !== 'All' && (
            <div className="pt-1 flex items-center justify-between text-xs text-slate-400">
              <span>
                Findings Register filtered to{' '}
                <strong className="text-slate-200">{activeSeverityFilter}</strong> severity.
              </span>
              <button
                type="button"
                onClick={() => onSelectSeverityFilter('All')}
                className="font-medium text-blue-400 hover:text-blue-300 transition-colors"
              >
                Show all severities
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
