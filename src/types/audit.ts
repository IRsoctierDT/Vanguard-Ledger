export type FindingStatus = 'open' | 'in_progress' | 'remediated' | 'verified';

export type ServerHealthStatus = 'checking' | 'connected' | 'offline';

export type WorkspaceView =
  | { kind: 'overview' }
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
  severity: 'Critical' | 'High' | 'Medium';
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

export function severityTextClass(severity: 'Critical' | 'High' | 'Medium'): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-700 font-semibold';
    case 'High':
      return 'text-amber-700 font-semibold';
    case 'Medium':
      return 'text-slate-700 font-medium';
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
