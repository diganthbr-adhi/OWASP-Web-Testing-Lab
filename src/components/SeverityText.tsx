import { AlertCircle, AlertTriangle, CheckCircle2, Clock, Info, ShieldAlert } from 'lucide-react';
import { FindingStatus, Severity } from '../types/lab';

export function SeverityText({ severity }: { severity: Severity }) {
  switch (severity) {
    case Severity.Critical:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-700 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Critical</span>
        </span>
      );
    case Severity.High:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-800 whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>High</span>
        </span>
      );
    case Severity.Medium:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-800 whitespace-nowrap">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Medium</span>
        </span>
      );
    case Severity.Low:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 whitespace-nowrap">
          <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Low</span>
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 whitespace-nowrap">
          <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Informational</span>
        </span>
      );
  }
}

export function StatusText({ status }: { status: FindingStatus }) {
  switch (status) {
    case FindingStatus.Remediated:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Remediated</span>
        </span>
      );
    case FindingStatus.NeedsReview:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-800 whitespace-nowrap">
          <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Needs Review</span>
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 whitespace-nowrap">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Confirmed</span>
        </span>
      );
  }
}
