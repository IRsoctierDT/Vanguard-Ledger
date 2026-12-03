import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, FileText, Loader2 } from 'lucide-react';
import { generateFullAuditBundleMarkdown } from '../shared/auditCatalog';
import { downloadTextFile } from '../types/audit';
import { apiFetch } from '../lib/api';

interface RepoExplorerProps {
  initialFile?: string;
}

const REPO_FILE_GROUPS: { label: string; files: { path: string; caption: string }[] }[] = [
  {
    label: 'Project Overview',
    files: [{ path: 'README.md', caption: 'Clean GitHub project README with Learn More index' }],
  },
  {
    label: 'Learn More Guides',
    files: [
      { path: 'docs/guides/01-setup-and-sandboxing.md', caption: '01 · Local setup & sql.js sandbox' },
      { path: 'docs/guides/02-vulnerability-taxonomy.md', caption: '02 · OWASP classes & risk model' },
      { path: 'docs/guides/03-live-exploit-lab-workflow.md', caption: '03 · Running before/after payloads' },
      { path: 'docs/guides/04-remediation-patterns.md', caption: '04 · Code-level security fixes' },
      { path: 'docs/guides/05-input-validation-and-boundaries.md', caption: '05 · Ingress, Zod & SSRF guards' },
      { path: 'docs/guides/06-verification-and-evaluation.md', caption: '06 · 12-test PoC suite & scoring' },
      { path: 'docs/guides/07-contributing-new-findings.md', caption: '07 · Adding new findings safely' },
    ],
  },
  {
    label: 'Source Code Comparison',
    files: [
      { path: 'vulnerable-app/routes.vulnerable.ts', caption: 'Original vulnerable baseline' },
      { path: 'server/security.ts', caption: 'Hardened crypto, Zod, path & SSRF guards' },
    ],
  },
  {
    label: 'Vulnerability Reports',
    files: [
      { path: 'docs/vulnerabilities/01-sql-injection.md', caption: 'VULN-01 · Critical' },
      { path: 'docs/vulnerabilities/02-broken-access-control-idor.md', caption: 'VULN-02 · Critical' },
      { path: 'docs/vulnerabilities/03-mass-assignment.md', caption: 'VULN-03 · High' },
      { path: 'docs/vulnerabilities/04-stored-xss-and-csp.md', caption: 'VULN-04 · High' },
      { path: 'docs/vulnerabilities/05-broken-auth-token-forgery.md', caption: 'VULN-05 · High' },
      { path: 'docs/vulnerabilities/06-path-traversal-and-ssrf.md', caption: 'VULN-06 · Medium' },
      { path: 'docs/vulnerabilities/07-security-misconfiguration.md', caption: 'VULN-07 · High' },
      { path: 'docs/vulnerabilities/08-supply-chain-and-integrity.md', caption: 'VULN-08 · High' },
      { path: 'docs/vulnerabilities/09-security-logging-and-alerting.md', caption: 'VULN-09 · Low' },
      { path: 'docs/vulnerabilities/10-mishandling-exceptional-conditions.md', caption: 'VULN-10 · Medium' },
    ],
  },
];

export function RepoExplorer({ initialFile = 'README.md' }: RepoExplorerProps) {
  const [activeFile, setActiveFile] = useState(initialFile);
  const [content, setContent] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setActiveFile(initialFile);
  }, [initialFile]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    apiFetch(`/api/repo/file?path=${encodeURIComponent(activeFile)}`)
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`Could not load ${activeFile}`);
        }
        return (await res.json()) as { path: string; content: string };
      })
      .then((data) => {
        if (!cancelled) {
          setContent(data.content);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load repository file.');
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [activeFile]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleDownloadFullBundle = () => {
    downloadTextFile('vanguard-ledger-security-audit-report.md', generateFullAuditBundleMarkdown());
  };

  const isCodeFile = activeFile.endsWith('.ts');

  return (
    <div className="space-y-6">
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-50">
            Repository Deliverables &amp; README
          </h1>
          <p className="mt-1 text-sm text-slate-300">
            Inspect the repository README, pre-remediation vulnerable handlers, hardened backend
            security primitives, and standalone Markdown vulnerability reports directly from disk.
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadFullBundle}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Download Complete Audit (.md)</span>
        </button>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* File Tree */}
        <aside className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-xl p-4 space-y-5">
          {REPO_FILE_GROUPS.map((group) => (
            <div key={group.label} className="space-y-1">
              <div className="px-2.5 pb-1 text-xs font-medium text-slate-400">{group.label}</div>
              {group.files.map((file) => {
                const isSelected = activeFile === file.path;
                const Icon = file.path.endsWith('.ts') ? FileCode2 : FileText;
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setActiveFile(file.path)}
                    className={`w-full text-left px-2.5 py-2 rounded-lg transition-colors ${
                      isSelected
                        ? 'bg-slate-800 text-white'
                        : 'text-slate-300 hover:bg-slate-800/50 hover:text-white'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <Icon
                        className={`w-3.5 h-3.5 shrink-0 ${
                          isSelected ? 'text-blue-400' : 'text-slate-500'
                        }`}
                        aria-hidden="true"
                      />
                      <span
                        className={`font-mono text-xs truncate ${
                          isSelected ? 'font-semibold' : 'font-medium'
                        }`}
                      >
                        {file.path}
                      </span>
                    </div>
                    <div className="pl-5.5 mt-0.5 text-[11px] text-slate-400">{file.caption}</div>
                  </button>
                );
              })}
            </div>
          ))}
        </aside>

        {/* File Viewer */}
        <section className="lg:col-span-8 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-3 bg-[#0D1321]">
            <span className="font-mono text-xs font-semibold text-slate-100 truncate">
              /{activeFile}
            </span>
            <div className="flex items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={handleCopy}
                disabled={loading || Boolean(error)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white transition-colors disabled:opacity-50"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy File</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(activeFile.split('/').pop() ?? 'document.md', content)
                }
                disabled={loading || Boolean(error)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download</span>
              </button>
            </div>
          </div>

          {loading ? (
            <div className="p-10 flex items-center justify-center gap-2 text-xs text-slate-400">
              <Loader2 className="w-4 h-4 animate-spin text-blue-400" aria-hidden="true" />
              <span>Loading repository file...</span>
            </div>
          ) : error ? (
            <div className="p-6 text-sm text-red-400">{error}</div>
          ) : isCodeFile ? (
            <pre className="p-5 text-xs font-mono leading-relaxed bg-[#070B14] text-slate-100 overflow-x-auto max-h-[720px]">
              <code>{content}</code>
            </pre>
          ) : (
            <pre className="p-6 text-xs sm:text-[13px] font-mono leading-relaxed text-slate-200 bg-[#070B14] overflow-x-auto whitespace-pre-wrap max-h-[720px]">
              {content}
            </pre>
          )}
        </section>
      </div>
    </div>
  );
}
