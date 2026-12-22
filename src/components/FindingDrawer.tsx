import { useEffect, useState } from 'react';
import { ArrowRight, Check, Copy, Trash2, X } from 'lucide-react';
import { Finding, FindingStatus, LabDomain } from '../types/lab';
import { sanitizeEvidence } from '../utils/sanitizer';
import { CodeComparison } from './CodeComparison';
import { SeverityText, StatusText } from './SeverityText';

interface FindingDrawerProps {
  finding: Finding | null;
  onClose: () => void;
  onUpdateStatus: (findingId: string, status: FindingStatus) => void;
  onUpdateNotes: (findingId: string, notes: string) => void;
  onDelete: (findingId: string) => void;
  onOpenLab: (domain: LabDomain) => void;
}

export function FindingDrawer({
  finding,
  onClose,
  onUpdateStatus,
  onUpdateNotes,
  onDelete,
  onOpenLab,
}: FindingDrawerProps) {
  const [notesDraft, setNotesDraft] = useState('');
  const [copiedProof, setCopiedProof] = useState(false);

  useEffect(() => {
    setNotesDraft(finding?.notes ?? '');
    setCopiedProof(false);
  }, [finding]);

  useEffect(() => {
    if (!finding) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [finding, onClose]);

  if (!finding) return null;

  const proofRedaction = sanitizeEvidence(finding.minimalProof);
  const evidenceRedaction = sanitizeEvidence(finding.evidenceSummary);

  const handleCopyProof = async () => {
    try {
      await navigator.clipboard.writeText(proofRedaction.sanitized);
      setCopiedProof(true);
      window.setTimeout(() => setCopiedProof(false), 1600);
    } catch {
      setCopiedProof(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35"
      role="dialog"
      aria-modal="true"
      aria-labelledby="drawer-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-slate-200 shrink-0">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="font-mono font-medium text-slate-700">{finding.id}</span>
              <span aria-hidden="true">·</span>
              <span>{finding.owaspCategory}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{finding.cwe}</span>
            </div>
            <h2 id="drawer-title" className="text-lg font-semibold text-slate-900 leading-snug">
              {finding.title}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close finding details"
            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer shrink-0"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-100">
            <div className="flex items-center gap-5">
              <div>
                <p className="text-xs text-slate-500 mb-1">Severity</p>
                <SeverityText severity={finding.severity} />
              </div>
              <div>
                <p className="text-xs text-slate-500 mb-1">Current Status</p>
                <StatusText status={finding.status} />
              </div>
              <div>
                <p className="text-xs text-slate-500 mb-1">Component</p>
                <p className="text-xs font-mono text-slate-800">{finding.affectedComponent}</p>
              </div>
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
              {[FindingStatus.Confirmed, FindingStatus.NeedsReview, FindingStatus.Remediated].map(
                (st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => onUpdateStatus(finding.id, st)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      finding.status === st
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {st}
                  </button>
                )
              )}
            </div>
          </div>

          <section className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-800">Sanitized Evidence Summary</h3>
              {evidenceRedaction.total + proofRedaction.total > 0 && (
                <span className="text-xs text-emerald-700 font-medium">
                  {evidenceRedaction.total + proofRedaction.total} sensitive pattern(s) redacted
                </span>
              )}
            </div>
            <p className="text-sm text-slate-700 leading-relaxed">{evidenceRedaction.sanitized}</p>
          </section>

          <section className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-800">Minimal Proof (Local Lab Trace)</h3>
              <button
                type="button"
                onClick={handleCopyProof}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900 cursor-pointer"
              >
                {copiedProof ? (
                  <>
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copy sanitized proof</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3.5 text-xs font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
              {proofRedaction.sanitized}
            </pre>
          </section>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-5 pt-1">
            <section className="space-y-1.5">
              <h3 className="text-xs font-semibold text-slate-800">Root Cause</h3>
              <p className="text-sm text-slate-700 leading-relaxed">{finding.rootCause}</p>
            </section>
            <section className="space-y-1.5">
              <h3 className="text-xs font-semibold text-slate-800">Business Impact</h3>
              <p className="text-sm text-slate-700 leading-relaxed">{finding.businessImpact}</p>
            </section>
          </div>

          <section className="space-y-1.5">
            <h3 className="text-xs font-semibold text-slate-800">Recommended Remediation</h3>
            <p className="text-sm text-slate-700 leading-relaxed">{finding.remediation}</p>
          </section>

          <section className="pt-1">
            <CodeComparison example={finding.codeExample} compact />
          </section>

          <section className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-800">Verification Checklist</h3>
            <ol className="list-decimal list-inside space-y-1.5 text-sm text-slate-700">
              {finding.verificationSteps.map((step, idx) => (
                <li key={idx} className="leading-relaxed">
                  {step}
                </li>
              ))}
            </ol>
          </section>

          <section className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-800">Proof Capture History</h3>
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
              {finding.proofHistory.map((entry) => (
                <div key={entry.id} className="p-3 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-800">
                      {entry.source} · {entry.outcome}
                    </span>
                    <span className="font-mono text-slate-500 tabular-nums">{entry.timestamp}</span>
                  </div>
                  <p className="text-xs text-slate-600">{entry.summary}</p>
                  <p className="text-xs font-mono text-slate-500 whitespace-pre-wrap">{entry.sanitizedTrace}</p>
                </div>
              ))}
            </div>
          </section>

          <section className="space-y-2">
            <label htmlFor="reviewer-notes" className="block text-xs font-semibold text-slate-800">
              Reviewer Notes (auto-saved)
            </label>
            <textarea
              id="reviewer-notes"
              rows={3}
              value={notesDraft}
              onChange={(e) => {
                setNotesDraft(e.target.value);
                onUpdateNotes(finding.id, e.target.value);
              }}
              placeholder="Document owner follow-up or re-test target date..."
              className="w-full px-3 py-2 text-sm text-slate-800 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            />
          </section>
        </div>

        <div className="flex items-center justify-between gap-3 px-6 py-4 border-t border-slate-200 bg-slate-50 shrink-0">
          {finding.isCustom ? (
            <button
              type="button"
              onClick={() => {
                onDelete(finding.id);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 hover:text-rose-900 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Delete Finding</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                onOpenLab(finding.domain);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:text-blue-900 cursor-pointer"
            >
              <span>Open Linked Lab</span>
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}

          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
