export type FindingStatus = 'open' | 'in_progress' | 'remediated' | 'verified';

export type ServerHealthStatus = 'checking' | 'connected' | 'offline' | 'preview';

export type WorkspaceView =
  | { kind: 'overview' }
  | { kind: 'taxonomy' }
  | { kind: 'lab'; vulnId: string }
  | { kind: 'report'; vulnId: string }
  | { kind: 'repo'; initialFile?: string };

export interface LabExecutionResponse {
  vulnId: string;
  mode: 'vulnerable' | 'remediated';
  statusCode: number;
  statusText: string;
  verdict: 'exploited' | 'blocked' | 'allowed_legitimate';
  verdictLabel: string;
  summary: string;
  responseHeaders: Record<string, string>;
  responseBody: Record<string, unknown>;
  executionTrace: string[];
  durationMs: number;
}

export interface VerificationSuiteItem {
  vulnId: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  before: LabExecutionResponse;
  after: LabExecutionResponse;
  verifiedRemediated: boolean;
}

export interface VerificationSuiteResponse {
  executedAt: string;
  total: number;
  passed: number;
  results: VerificationSuiteItem[];
}

export function severityTextClass(severity: 'Critical' | 'High' | 'Medium' | 'Low'): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-400 font-semibold';
    case 'High':
      return 'text-amber-400 font-semibold';
    case 'Medium':
      return 'text-blue-400 font-medium';
    case 'Low':
      return 'text-slate-300 font-medium';
  }
}

export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
