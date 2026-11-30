import { VULNERABILITY_FINDINGS } from '../shared/auditCatalog';
import type { FindingStatus } from '../types/audit';

interface AuditProgressSliderProps {
  findingStatuses: Record<string, FindingStatus>;
  onScrubStage: (stage: number) => void;
}

const STAGE_MILESTONES = [
  { stage: 0, shortLabel: 'Base', description: 'Initial audit baseline: all 10 vulnerabilities open' },
  { stage: 1, shortLabel: '01. SQLi', description: 'Parameterized SQLite queries and tenant scoping applied' },
  { stage: 2, shortLabel: '02. IDOR', description: 'Object-level ownership authorization enforced on invoices' },
  { stage: 3, shortLabel: '03. Mass', description: 'Strict Zod allowlist blocking privilege escalation on profiles' },
  { stage: 4, shortLabel: '04. XSS', description: 'Safe React rendering, https-only links, and strict CSP active' },
  { stage: 5, shortLabel: '05. Auth', description: 'HMAC-SHA256 tokens, scrypt hashing, and rate limiting active' },
  { stage: 6, shortLabel: '06. SSRF', description: 'Canonical path confinement and SSRF host guards active' },
  { stage: 7, shortLabel: '07. CORS', description: 'Explicit CORS origin allowlist and debug routes disabled' },
  { stage: 8, shortLabel: '08. Supply', description: 'Webhook HMAC verification and pinned SHA-256 plugin digests active' },
  { stage: 9, shortLabel: '09. Logs', description: 'Sanitized structured JSON logging, redaction, and brute-force alerts active' },
  { stage: 10, shortLabel: '10. Fail', description: 'Full remediation complete: fail-closed exception handling verified' },
];

export function AuditProgressSlider({
  findingStatuses,
  onScrubStage,
}: AuditProgressSliderProps) {
  const total = VULNERABILITY_FINDINGS.length;

  let verifiedCount = 0;
  let remediatedOnlyCount = 0;
  let inProgressCount = 0;
  let openCount = 0;

  for (const finding of VULNERABILITY_FINDINGS) {
    const status = findingStatuses[finding.id] ?? 'remediated';
    if (status === 'verified') verifiedCount += 1;
    else if (status === 'remediated') remediatedOnlyCount += 1;
    else if (status === 'in_progress') inProgressCount += 1;
    else openCount += 1;
  }

  const completedCount = verifiedCount + remediatedOnlyCount;
  const percent = Math.round((completedCount / total) * 100);
  const activeMilestone = STAGE_MILESTONES[completedCount] ?? STAGE_MILESTONES[total];

  const barFillClass =
    completedCount === total
      ? 'bg-emerald-500'
      : completedCount >= 3
        ? 'bg-blue-500'
        : completedCount > 0
          ? 'bg-amber-400'
          : 'bg-red-500';

  return (
    <section
      aria-label="Audit remediation progress"
      className="bg-[#111827] border border-slate-800 rounded-xl p-6 space-y-5"
    >
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="font-medium text-slate-300">Audit Progress Timeline</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-50 font-semibold">
              {completedCount} / {total} Remediated ({percent}%)
            </span>
          </div>
          <h2 className="mt-1 text-base font-semibold text-slate-50">
            Stage {completedCount}: {activeMilestone.description}
          </h2>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => onScrubStage(0)}
            className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-900 border border-slate-700 hover:bg-slate-800 hover:text-white rounded-lg transition-colors whitespace-nowrap"
          >
            Baseline (0/{total})
          </button>
          <button
            type="button"
            onClick={() => onScrubStage(total)}
            className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-900 border border-slate-700 hover:bg-slate-800 hover:text-white rounded-lg transition-colors whitespace-nowrap"
          >
            Remediated ({total}/{total})
          </button>
        </div>
      </div>

      {/* Interactive Slider Track */}
      <div className="space-y-3">
        <div className="relative flex items-center h-6">
          <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden border border-slate-700/80">
            <div
              className={`h-full transition-all duration-150 ${barFillClass}`}
              style={{ width: `${percent}%` }}
            />
          </div>

          <input
            type="range"
            min={0}
            max={total}
            step={1}
            value={completedCount}
            onChange={(e) => onScrubStage(Number(e.target.value))}
            aria-label="Audit remediation progress slider"
            aria-valuemin={0}
            aria-valuemax={total}
            aria-valuenow={completedCount}
            aria-valuetext={`Stage ${completedCount} of ${total}: ${percent}% remediated`}
            className="absolute inset-0 w-full h-full opacity-0 cursor-pointer z-10"
          />

          <div
            className="pointer-events-none absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-5 h-5 rounded-full bg-slate-50 border-2 border-blue-500 shadow-md transition-all duration-150"
            style={{ left: `${percent}%` }}
            aria-hidden="true"
          />
        </div>

        {/* Clickable Milestone Stops */}
        <div className="grid grid-cols-4 sm:grid-cols-6 lg:grid-cols-11 gap-1 pt-0.5">
          {STAGE_MILESTONES.map((milestone) => {
            const isActive = milestone.stage === completedCount;
            const isPassed = milestone.stage <= completedCount;
            return (
              <button
                key={milestone.stage}
                type="button"
                onClick={() => onScrubStage(milestone.stage)}
                className={`text-left sm:text-center px-1 py-1 rounded-md text-[11px] transition-colors truncate ${
                  isActive
                    ? 'font-semibold text-white bg-slate-800'
                    : isPassed
                      ? 'font-medium text-slate-300 hover:bg-slate-800/60'
                      : 'text-slate-500 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                {milestone.shortLabel}
              </button>
            );
          })}
        </div>
      </div>

      {/* Status Counts Breakdown */}
      <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-400">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <div className="inline-flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
            <span>Verified Live:</span>
            <span className="font-mono tabular-nums font-semibold text-slate-50">
              {verifiedCount}
            </span>
          </div>
          <div className="inline-flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-500" aria-hidden="true" />
            <span>Remediated:</span>
            <span className="font-mono tabular-nums font-semibold text-slate-50">
              {remediatedOnlyCount}
            </span>
          </div>
          <div className="inline-flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-amber-400" aria-hidden="true" />
            <span>In Progress:</span>
            <span className="font-mono tabular-nums font-semibold text-slate-50">
              {inProgressCount}
            </span>
          </div>
          <div className="inline-flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-red-500" aria-hidden="true" />
            <span>Open:</span>
            <span className="font-mono tabular-nums font-semibold text-slate-50">{openCount}</span>
          </div>
        </div>

        <span className="text-slate-500">
          Drag slider or click any stage to preview posture transitions
        </span>
      </div>
    </section>
  );
}
