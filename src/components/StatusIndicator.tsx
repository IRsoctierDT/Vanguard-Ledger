import { CheckCircle2 } from 'lucide-react';
import type { FindingStatus, ServerHealthStatus } from '../types/audit';

interface FindingStatusIndicatorProps {
  status: FindingStatus;
  compact?: boolean;
}

const FINDING_STATUS_CONFIG: Record<
  FindingStatus,
  { label: string; dotClass: string; textClass: string }
> = {
  open: {
    label: 'Open',
    dotClass: 'bg-red-600',
    textClass: 'text-red-700 font-medium',
  },
  in_progress: {
    label: 'In Progress',
    dotClass: 'bg-amber-500',
    textClass: 'text-amber-700 font-medium',
  },
  remediated: {
    label: 'Remediated',
    dotClass: 'bg-emerald-600',
    textClass: 'text-emerald-700 font-medium',
  },
  verified: {
    label: 'Verified Live',
    dotClass: 'bg-emerald-600',
    textClass: 'text-emerald-700 font-semibold',
  },
};

export function FindingStatusIndicator({
  status,
  compact = false,
}: FindingStatusIndicatorProps) {
  const config = FINDING_STATUS_CONFIG[status];

  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap ${config.textClass}`}>
      {status === 'verified' ? (
        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" aria-hidden="true" />
      ) : (
        <span
          className={`w-2 h-2 rounded-full shrink-0 ${config.dotClass}`}
          aria-hidden="true"
        />
      )}
      {!compact && <span>{config.label}</span>}
    </span>
  );
}

interface ConnectionStatusIndicatorProps {
  status: ServerHealthStatus;
  onRefresh?: () => void;
}

export function ConnectionStatusIndicator({
  status,
  onRefresh,
}: ConnectionStatusIndicatorProps) {
  const meta =
    status === 'connected'
      ? {
          label: 'Sandbox API Online',
          dotClass: 'bg-emerald-600',
          textClass: 'text-slate-700',
        }
      : status === 'checking'
        ? {
            label: 'Checking API...',
            dotClass: 'bg-amber-500',
            textClass: 'text-slate-600',
          }
        : {
            label: 'Sandbox API Offline',
            dotClass: 'bg-red-600',
            textClass: 'text-red-700',
          };

  return (
    <div className="flex items-center justify-between gap-2 text-xs">
      <span className={`inline-flex items-center gap-2 font-medium ${meta.textClass}`}>
        <span className={`w-2 h-2 rounded-full shrink-0 ${meta.dotClass}`} aria-hidden="true" />
        <span>{meta.label}</span>
      </span>
      {onRefresh && (
        <button
          type="button"
          onClick={onRefresh}
          className="text-[11px] font-medium text-slate-500 hover:text-slate-900 transition-colors"
        >
          Recheck
        </button>
      )}
    </div>
  );
}
