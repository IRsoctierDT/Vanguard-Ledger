import {
  BookOpen,
  Crosshair,
  FileText,
  FlaskConical,
  LayoutDashboard,
  ShieldCheck,
  X,
} from 'lucide-react';
import { VULNERABILITY_FINDINGS } from '../shared/auditCatalog';
import {
  severityTextClass,
  type FindingStatus,
  type ServerHealthStatus,
  type WorkspaceView,
} from '../types/audit';
import { ConnectionStatusIndicator, FindingStatusIndicator } from './StatusIndicator';

interface SidebarProps {
  view: WorkspaceView;
  onNavigate: (next: WorkspaceView) => void;
  findingStatuses: Record<string, FindingStatus>;
  serverHealth: ServerHealthStatus;
  onRecheckHealth: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({
  view,
  onNavigate,
  findingStatuses,
  serverHealth,
  onRecheckHealth,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const completedCount = VULNERABILITY_FINDINGS.filter((f) => {
    const s = findingStatuses[f.id] ?? 'remediated';
    return s === 'remediated' || s === 'verified';
  }).length;

  const handleSelect = (next: WorkspaceView) => {
    onNavigate(next);
    onCloseMobile();
  };

  const navContent = (
    <div className="flex h-full flex-col bg-[#0D1321] border-r border-slate-800">
      <div className="flex items-center justify-between px-5 h-16 border-b border-slate-800 shrink-0">
        <button
          type="button"
          onClick={() => handleSelect({ kind: 'overview' })}
          className="flex items-center gap-2.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded-md"
        >
          <ShieldCheck className="w-5 h-5 text-blue-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
            Vanguard Audit
          </span>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-2 text-slate-400 hover:text-white rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          aria-label="Close navigation menu"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-5 space-y-7">
        <nav aria-label="Workspace views" className="space-y-1">
          <div className="px-2.5 pb-1.5 text-xs font-medium text-slate-400">Workspace</div>
          <button
            type="button"
            onClick={() => handleSelect({ kind: 'overview' })}
            className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm rounded-lg transition-colors whitespace-nowrap ${
              view.kind === 'overview'
                ? 'bg-slate-800/90 text-white font-semibold'
                : 'text-slate-300 hover:bg-slate-800/45 hover:text-white font-medium'
            }`}
          >
            <LayoutDashboard className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Audit Overview</span>
          </button>

          <button
            type="button"
            onClick={() => handleSelect({ kind: 'taxonomy' })}
            className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm rounded-lg transition-colors whitespace-nowrap ${
              view.kind === 'taxonomy'
                ? 'bg-slate-800/90 text-white font-semibold'
                : 'text-slate-300 hover:bg-slate-800/45 hover:text-white font-medium'
            }`}
          >
            <Crosshair className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Risk Taxonomy</span>
          </button>

          <button
            type="button"
            onClick={() =>
              handleSelect({
                kind: 'lab',
                vulnId: view.kind === 'report' || view.kind === 'lab' ? view.vulnId : 'VULN-01',
              })
            }
            className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm rounded-lg transition-colors whitespace-nowrap ${
              view.kind === 'lab'
                ? 'bg-slate-800/90 text-white font-semibold'
                : 'text-slate-300 hover:bg-slate-800/45 hover:text-white font-medium'
            }`}
          >
            <FlaskConical className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Live Exploit Lab</span>
          </button>

          <button
            type="button"
            onClick={() => handleSelect({ kind: 'repo', initialFile: 'README.md' })}
            className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm rounded-lg transition-colors whitespace-nowrap ${
              view.kind === 'repo'
                ? 'bg-slate-800/90 text-white font-semibold'
                : 'text-slate-300 hover:bg-slate-800/45 hover:text-white font-medium'
            }`}
          >
            <BookOpen className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Repository &amp; README</span>
          </button>
        </nav>

        <nav aria-label="Vulnerability reports" className="space-y-1">
          <div className="flex items-center justify-between px-2.5 pb-1.5 text-xs font-medium text-slate-400">
            <span>Vulnerability Reports</span>
            <span className="font-mono tabular-nums text-slate-500">
              {VULNERABILITY_FINDINGS.length}
            </span>
          </div>

          {VULNERABILITY_FINDINGS.map((finding) => {
            const isActive = view.kind === 'report' && view.vulnId === finding.id;
            const status = findingStatuses[finding.id] ?? 'remediated';

            return (
              <button
                key={finding.id}
                type="button"
                onClick={() => handleSelect({ kind: 'report', vulnId: finding.id })}
                className={`w-full text-left px-2.5 py-2 rounded-lg transition-colors group ${
                  isActive
                    ? 'bg-slate-800/90 text-white'
                    : 'text-slate-300 hover:bg-slate-800/45 hover:text-white'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileText
                      className={`w-3.5 h-3.5 shrink-0 ${
                        isActive ? 'text-blue-400' : 'text-slate-500 group-hover:text-slate-300'
                      }`}
                      aria-hidden="true"
                    />
                    <span className={`text-sm truncate ${isActive ? 'font-semibold' : 'font-medium'}`}>
                      {finding.number}. {finding.shortTitle}
                    </span>
                  </div>
                  <FindingStatusIndicator status={status} compact />
                </div>
                <div className="mt-0.5 pl-5.5 flex items-center gap-1.5 text-xs text-slate-400">
                  <span className={severityTextClass(finding.severity)}>{finding.severity}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">CVSS {finding.cvssScore}</span>
                </div>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="px-5 py-4 border-t border-slate-800 space-y-2.5 shrink-0">
        <ConnectionStatusIndicator status={serverHealth} onRefresh={onRecheckHealth} />
        <div className="text-xs text-slate-400 font-mono tabular-nums">
          Progress: {completedCount} / {VULNERABILITY_FINDINGS.length} remediated
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-[268px] shrink-0 h-screen sticky top-0">{navContent}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative w-[280px] max-w-[85vw] h-full shadow-2xl">{navContent}</aside>
        </div>
      )}
    </>
  );
}
