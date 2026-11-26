import { useCallback, useEffect, useState } from 'react';
import { Download, Menu } from 'lucide-react';
import {
  generateFullAuditBundleMarkdown,
  VULNERABILITY_FINDINGS,
} from './shared/auditCatalog';
import { AuditOverview } from './components/AuditOverview';
import { LiveExploitLab } from './components/LiveExploitLab';
import { RepoExplorer } from './components/RepoExplorer';
import { Sidebar } from './components/Sidebar';
import { VulnerabilityReport } from './components/VulnerabilityReport';
import {
  downloadTextFile,
  type FindingStatus,
  type ServerHealthStatus,
  type VerificationSuiteResponse,
  type WorkspaceView,
} from './types/audit';

function createInitialStatuses(): Record<string, FindingStatus> {
  const initial: Record<string, FindingStatus> = {};
  for (const finding of VULNERABILITY_FINDINGS) {
    initial[finding.id] = 'remediated';
  }
  return initial;
}

export default function App() {
  const [view, setView] = useState<WorkspaceView>({ kind: 'overview' });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [suiteResult, setSuiteResult] = useState<VerificationSuiteResponse | null>(null);
  const [suiteRunning, setSuiteRunning] = useState(false);
  const [suiteError, setSuiteError] = useState<string | null>(null);
  const [findingStatuses, setFindingStatuses] =
    useState<Record<string, FindingStatus>>(createInitialStatuses);
  const [serverHealth, setServerHealth] = useState<ServerHealthStatus>('checking');

  const checkServerHealth = useCallback(async () => {
    setServerHealth('checking');
    try {
      const res = await fetch('/api/health');
      setServerHealth(res.ok ? 'connected' : 'offline');
    } catch {
      setServerHealth('offline');
    }
  }, []);

  useEffect(() => {
    void checkServerHealth();
  }, [checkServerHealth]);

  const handleMarkVerified = (vulnId: string) => {
    setFindingStatuses((prev) => {
      if (prev[vulnId] === 'verified') return prev;
      return { ...prev, [vulnId]: 'verified' };
    });
  };

  const handleUpdateFindingStatus = (vulnId: string, status: FindingStatus) => {
    setFindingStatuses((prev) => ({ ...prev, [vulnId]: status }));
  };

  const handleScrubStage = (stage: number) => {
    setFindingStatuses((prev) => {
      const next: Record<string, FindingStatus> = {};
      VULNERABILITY_FINDINGS.forEach((finding, idx) => {
        if (idx < stage) {
          next[finding.id] = prev[finding.id] === 'verified' ? 'verified' : 'remediated';
        } else if (idx === stage && stage > 0 && stage < VULNERABILITY_FINDINGS.length) {
          next[finding.id] = 'in_progress';
        } else {
          next[finding.id] = 'open';
        }
      });
      return next;
    });
  };

  const handleRunVerificationSuite = async () => {
    setSuiteRunning(true);
    setSuiteError(null);
    try {
      const res = await fetch('/api/audit/verify-all', { method: 'POST' });
      if (!res.ok) {
        throw new Error(`Verification suite failed with HTTP ${res.status}`);
      }
      const data = (await res.json()) as VerificationSuiteResponse;
      setSuiteResult(data);
      setServerHealth('connected');
      setFindingStatuses((prev) => {
        const next = { ...prev };
        for (const item of data.results) {
          if (item.verifiedRemediated) {
            next[item.vulnId] = 'verified';
          }
        }
        return next;
      });
    } catch (err) {
      setSuiteError(
        err instanceof Error ? err.message : 'Unable to execute automated verification suite.',
      );
    } finally {
      setSuiteRunning(false);
    }
  };

  const handleExportReport = () => {
    downloadTextFile(
      'vanguard-ledger-security-audit-report.md',
      generateFullAuditBundleMarkdown(),
    );
  };

  const currentFinding =
    view.kind === 'report' || view.kind === 'lab'
      ? VULNERABILITY_FINDINGS.find((f) => f.id === view.vulnId) ?? VULNERABILITY_FINDINGS[0]
      : null;

  const breadcrumbSegments = (() => {
    if (view.kind === 'overview') return ['Vanguard Audit', 'Overview'];
    if (view.kind === 'lab') {
      return ['Vanguard Audit', 'Live Exploit Lab', currentFinding?.id ?? 'VULN-01'];
    }
    if (view.kind === 'report') {
      return [
        'Vanguard Audit',
        'Findings',
        `${currentFinding?.number ?? '01'}. ${currentFinding?.shortTitle ?? ''}`,
      ];
    }
    return ['Vanguard Audit', 'Repository & README'];
  })();

  return (
    <div className="min-h-screen flex bg-[#FAFAFB] text-slate-900">
      <Sidebar
        view={view}
        onNavigate={setView}
        findingStatuses={findingStatuses}
        serverHealth={serverHealth}
        onRecheckHealth={() => void checkServerHealth()}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb trail on left + 1 primary action on right */}
        <header className="sticky top-0 z-30 h-16 bg-white/95 backdrop-blur-xs border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-950 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>

            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
              {breadcrumbSegments.map((segment, idx) => {
                const isLast = idx === breadcrumbSegments.length - 1;
                return (
                  <div key={`${segment}-${idx}`} className="flex items-center gap-2 min-w-0">
                    {idx > 0 && (
                      <span className="text-slate-300 select-none" aria-hidden="true">
                        /
                      </span>
                    )}
                    <span
                      className={
                        isLast
                          ? 'font-semibold text-slate-950 truncate'
                          : 'text-slate-500 whitespace-nowrap hidden sm:inline'
                      }
                    >
                      {segment}
                    </span>
                  </div>
                );
              })}
            </nav>
          </div>

          <div className="shrink-0">
            <button
              type="button"
              onClick={handleExportReport}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export Report</span>
            </button>
          </div>
        </header>

        <main className="flex-1 w-full max-w-[1220px] mx-auto px-4 sm:px-8 py-8">
          {view.kind === 'overview' && (
            <AuditOverview
              onNavigate={setView}
              findingStatuses={findingStatuses}
              onScrubStage={handleScrubStage}
              suiteResult={suiteResult}
              suiteRunning={suiteRunning}
              suiteError={suiteError}
              onRunVerificationSuite={handleRunVerificationSuite}
            />
          )}

          {view.kind === 'lab' && (
            <LiveExploitLab
              selectedVulnId={view.vulnId}
              onSelectVuln={(vulnId) => setView({ kind: 'lab', vulnId })}
              onNavigate={setView}
              onMarkVerified={handleMarkVerified}
            />
          )}

          {view.kind === 'report' && currentFinding && (
            <VulnerabilityReport
              finding={currentFinding}
              status={findingStatuses[currentFinding.id] ?? 'remediated'}
              onChangeStatus={(status) => handleUpdateFindingStatus(currentFinding.id, status)}
              onNavigate={setView}
            />
          )}

          {view.kind === 'repo' && <RepoExplorer initialFile={view.initialFile} />}
        </main>
      </div>
    </div>
  );
}
