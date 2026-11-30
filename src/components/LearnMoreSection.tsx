import { useState } from 'react';
import { ArrowRight, BookOpen } from 'lucide-react';
import type { WorkspaceView } from '../types/audit';

interface LearnMoreSectionProps {
  onNavigate: (next: WorkspaceView) => void;
}

type GuideCategory = 'All' | 'Setup & Scope' | 'Lab & Remediation' | 'Verification & Contributing';

interface LearnMoreItem {
  index: string;
  title: string;
  category: Exclude<GuideCategory, 'All'>;
  summary: string;
  repoPath: string;
  readTime: string;
  secondaryAction?: {
    label: string;
    target: WorkspaceView;
  };
}

const LEARN_MORE_ITEMS: LearnMoreItem[] = [
  {
    index: '01.',
    title: 'Detailed Local Setup & Sandboxing Guide',
    category: 'Setup & Scope',
    summary:
      'Environment variables, dependency roles, and how ephemeral per-request sql.js databases isolate every exploit run safely.',
    repoPath: 'docs/guides/01-setup-and-sandboxing.md',
    readTime: '3 min read',
  },
  {
    index: '02.',
    title: 'Introduction to Audited Vulnerability Classes',
    category: 'Setup & Scope',
    summary:
      'Complete OWASP Top 10 (2025) and OWASP API Security Top 10 coverage across all ten findings, CVSS 3.1 scoring vectors, and trust boundaries.',
    repoPath: 'docs/guides/02-vulnerability-taxonomy.md',
    readTime: '4 min read',
    secondaryAction: {
      label: 'Open Risk Taxonomy',
      target: { kind: 'taxonomy' },
    },
  },
  {
    index: '03.',
    title: 'Using the Live Exploit & Remediation Lab',
    category: 'Lab & Remediation',
    summary:
      'Step-by-step workflow for comparing vulnerable vs. remediated handlers in the workbench or directly via POST /api/audit/test.',
    repoPath: 'docs/guides/03-live-exploit-lab-workflow.md',
    readTime: '3 min read',
    secondaryAction: {
      label: 'Open Lab',
      target: { kind: 'lab', vulnId: 'VULN-01' },
    },
  },
  {
    index: '04.',
    title: 'Hardening & Remediation Patterns Walkthrough',
    category: 'Lab & Remediation',
    summary:
      'Side-by-side breakdown of prepared statements, tenant scoping, Zod allowlists, CSP, scrypt + HMAC-SHA256, and path/SSRF guards.',
    repoPath: 'docs/guides/04-remediation-patterns.md',
    readTime: '5 min read',
    secondaryAction: {
      label: 'View security.ts',
      target: { kind: 'repo', initialFile: 'server/security.ts' },
    },
  },
  {
    index: '05.',
    title: 'Input Validation & Boundary Defense',
    category: 'Lab & Remediation',
    summary:
      'Ingress controls enforced before business logic runs: 64 KB body caps, rate limiting, strict schemas, and allowlisted file access.',
    repoPath: 'docs/guides/05-input-validation-and-boundaries.md',
    readTime: '4 min read',
  },
  {
    index: '06.',
    title: 'Automated PoC Verification & Audit Scoring',
    category: 'Verification & Contributing',
    summary:
      'How the 20-request automated verification suite validates exploited-to-blocked transitions across all ten findings and feeds dashboard risk metrics.',
    repoPath: 'docs/guides/06-verification-and-evaluation.md',
    readTime: '3 min read',
  },
  {
    index: '07.',
    title: 'Contribute a New Vulnerability Case',
    category: 'Verification & Contributing',
    summary:
      'Contributor checklist and sandboxing rules for adding a new finding, vulnerable baseline handler, fix, and Markdown report.',
    repoPath: 'docs/guides/07-contributing-new-findings.md',
    readTime: '4 min read',
  },
];

const CATEGORIES: GuideCategory[] = [
  'All',
  'Setup & Scope',
  'Lab & Remediation',
  'Verification & Contributing',
];

export function LearnMoreSection({ onNavigate }: LearnMoreSectionProps) {
  const [activeCategory, setActiveCategory] = useState<GuideCategory>('All');

  const visibleItems =
    activeCategory === 'All'
      ? LEARN_MORE_ITEMS
      : LEARN_MORE_ITEMS.filter((item) => item.category === activeCategory);

  return (
    <section
      aria-label="Learn More documentation guides"
      className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden"
    >
      <div className="px-6 py-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-50">Learn More</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Progressive repository guides covering setup, vulnerability classes, live lab usage,
            remediation patterns, verification, and contributing.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            role="group"
            aria-label="Filter Learn More guides"
            className="flex flex-wrap items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg"
          >
            {CATEGORIES.map((category) => (
              <button
                key={category}
                type="button"
                onClick={() => setActiveCategory(category)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  activeCategory === category
                    ? 'bg-slate-800 text-white shadow-xs'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {category}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => onNavigate({ kind: 'repo', initialFile: 'README.md' })}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-400 hover:text-blue-300 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded-md px-2 py-1"
          >
            <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
            <span>README.md</span>
          </button>
        </div>
      </div>

      <ul className="divide-y divide-slate-800/70">
        {visibleItems.map((item) => (
          <li
            key={item.repoPath}
            className="px-6 py-4 hover:bg-slate-800/40 transition-colors flex flex-col md:flex-row md:items-center md:justify-between gap-3"
          >
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className="font-mono text-xs tabular-nums text-slate-500 shrink-0">
                  {item.index}
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate({ kind: 'repo', initialFile: item.repoPath })}
                  className="text-left text-sm font-semibold text-slate-100 hover:text-blue-400 transition-colors focus-visible:outline-none focus-visible:underline"
                >
                  {item.title}
                </button>
              </div>

              <p className="mt-1 pl-6 text-xs sm:text-[13px] text-slate-300 leading-relaxed max-w-3xl">
                {item.summary}
              </p>

              <div className="mt-1.5 pl-6 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span>{item.category}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[11px] text-slate-400">{item.repoPath}</span>
                <span aria-hidden="true">·</span>
                <span>{item.readTime}</span>
              </div>
            </div>

            <div className="pl-6 md:pl-0 flex items-center gap-4 shrink-0">
              {item.secondaryAction && (
                <button
                  type="button"
                  onClick={() => onNavigate(item.secondaryAction!.target)}
                  className="text-xs font-medium text-slate-400 hover:text-white transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded px-1.5 py-1"
                >
                  {item.secondaryAction.label}
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate({ kind: 'repo', initialFile: item.repoPath })}
                className="inline-flex items-center gap-1 text-xs font-semibold text-blue-400 hover:text-blue-300 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded px-1.5 py-1"
              >
                <span>Read Guide</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
