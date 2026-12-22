import { useState } from 'react';
import { X } from 'lucide-react';
import { Finding, FindingStatus, LabDomain, Severity } from '../types/lab';
import { sanitizeEvidence } from '../utils/sanitizer';

interface NewFindingModalProps {
  open: boolean;
  nextId: string;
  onClose: () => void;
  onCreate: (finding: Finding) => void;
}

const DOMAIN_OWASP_MAP: Record<LabDomain, string> = {
  [LabDomain.Authentication]: 'A07:2021 Identification & Auth Failures',
  [LabDomain.AccessControl]: 'A01:2021 Broken Access Control',
  [LabDomain.InputHandling]: 'A03:2021 Injection',
  [LabDomain.SecurityHeaders]: 'A05:2021 Security Misconfiguration',
};

export function NewFindingModal({ open, nextId, onClose, onCreate }: NewFindingModalProps) {
  const [title, setTitle] = useState('');
  const [domain, setDomain] = useState<LabDomain>(LabDomain.Authentication);
  const [severity, setSeverity] = useState<Severity>(Severity.Medium);
  const [cwe, setCwe] = useState('CWE-287');
  const [component, setComponent] = useState('/lab/endpoint');
  const [evidence, setEvidence] = useState('');
  const [rootCause, setRootCause] = useState('');
  const [businessImpact, setBusinessImpact] = useState('');
  const [remediation, setRemediation] = useState('');
  const [error, setError] = useState('');

  if (!open) return null;

  const previewRedaction = sanitizeEvidence(evidence);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !evidence.trim() || !rootCause.trim() || !businessImpact.trim()) {
      setError('Please complete the title, sanitized evidence, root cause, and business impact fields.');
      return;
    }

    const sanitizedText = previewRedaction.sanitized;
    const today = new Date().toISOString().slice(0, 10);
    const nowTime = new Date().toISOString().slice(0, 16).replace('T', ' ');

    const newFinding: Finding = {
      id: nextId,
      title: title.trim(),
      domain,
      owaspCategory: DOMAIN_OWASP_MAP[domain],
      cwe: cwe.trim() || 'CWE-000',
      severity,
      status: FindingStatus.Confirmed,
      affectedComponent: component.trim() || '/lab/local',
      evidenceSummary: sanitizedText,
      minimalProof: sanitizedText,
      rootCause: rootCause.trim(),
      businessImpact: businessImpact.trim(),
      remediation:
        remediation.trim() ||
        'Apply defense-in-depth validation and verify the control under the matching local lab module.',
      verificationSteps: [
        'Re-run the relevant check inside the local lab after applying the code change.',
        'Confirm sensitive tokens or identifiers remain masked in the exported report.',
      ],
      codeExample: {
        label: 'Remediation Reference Snippet',
        language: 'typescript',
        vulnerable: '// Document anti-pattern snippet from local code review',
        remediated: '// Replace with validated, least-privilege control implementation',
      },
      proofHistory: [
        {
          id: `pf-${Date.now()}`,
          timestamp: nowTime,
          source: 'Manual Note',
          summary: 'Custom sanitized finding recorded in local lab workbench.',
          sanitizedTrace: sanitizedText,
          redactionCount: previewRedaction.total,
          outcome: 'Observation',
        },
      ],
      notes: '',
      isCustom: true,
      lastUpdated: today,
    };

    onCreate(newFinding);
    setTitle('');
    setEvidence('');
    setRootCause('');
    setBusinessImpact('');
    setRemediation('');
    setError('');
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-finding-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl bg-white border border-slate-200 rounded-xl shadow-lg max-h-[90vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 id="new-finding-title" className="text-base font-semibold text-slate-900">
              Add Sanitized Finding ({nextId})
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Emails, Bearer/JWT tokens, session cookies, secrets, and IPv4 addresses are masked automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg cursor-pointer"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="overflow-y-auto px-6 py-5 space-y-4">
          {error && (
            <p className="text-xs font-medium text-rose-700 bg-rose-50 border border-rose-200 rounded-lg px-3 py-2">
              {error}
            </p>
          )}

          <div className="space-y-1">
            <label htmlFor="f-title" className="block text-xs font-semibold text-slate-700">
              Finding Title
            </label>
            <input
              id="f-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Verbose Error Message Discloses Internal Stack Frame"
              className="w-full px-3 py-2 text-sm text-slate-900 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1">
              <label htmlFor="f-domain" className="block text-xs font-semibold text-slate-700">
                Lab Domain
              </label>
              <select
                id="f-domain"
                value={domain}
                onChange={(e) => setDomain(e.target.value as LabDomain)}
                className="w-full px-2.5 py-2 text-sm text-slate-900 bg-white border border-slate-300 rounded-lg"
              >
                <option value={LabDomain.Authentication}>Authentication</option>
                <option value={LabDomain.AccessControl}>Access Control</option>
                <option value={LabDomain.InputHandling}>Input Handling</option>
                <option value={LabDomain.SecurityHeaders}>Security Headers</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="f-severity" className="block text-xs font-semibold text-slate-700">
                Severity
              </label>
              <select
                id="f-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
                className="w-full px-2.5 py-2 text-sm text-slate-900 bg-white border border-slate-300 rounded-lg"
              >
                <option value={Severity.Critical}>Critical</option>
                <option value={Severity.High}>High</option>
                <option value={Severity.Medium}>Medium</option>
                <option value={Severity.Low}>Low</option>
                <option value={Severity.Info}>Informational</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="f-cwe" className="block text-xs font-semibold text-slate-700">
                CWE Reference
              </label>
              <input
                id="f-cwe"
                type="text"
                value={cwe}
                onChange={(e) => setCwe(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono text-slate-900 border border-slate-300 rounded-lg"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="f-component" className="block text-xs font-semibold text-slate-700">
              Affected Local Component
            </label>
            <input
              id="f-component"
              type="text"
              value={component}
              onChange={(e) => setComponent(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono text-slate-900 border border-slate-300 rounded-lg"
            />
          </div>

          <div className="space-y-1">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="f-evidence" className="block text-xs font-semibold text-slate-700">
                Evidence / Minimal Proof
              </label>
              {previewRedaction.total > 0 && (
                <span className="text-xs font-medium text-emerald-700">
                  {previewRedaction.total} secret/PII match(es) auto-masked
                </span>
              )}
            </div>
            <textarea
              id="f-evidence"
              rows={3}
              value={evidence}
              onChange={(e) => setEvidence(e.target.value)}
              placeholder="Paste minimal non-destructive local proof (tokens/emails auto-redacted)..."
              className="w-full px-3 py-2 text-xs font-mono text-slate-900 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            />
            {previewRedaction.total > 0 && (
              <pre className="p-2.5 text-xs font-mono bg-emerald-50 border border-emerald-200 rounded-lg text-emerald-900 whitespace-pre-wrap">
                {previewRedaction.sanitized}
              </pre>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="f-cause" className="block text-xs font-semibold text-slate-700">
                Root Cause
              </label>
              <textarea
                id="f-cause"
                rows={2}
                value={rootCause}
                onChange={(e) => setRootCause(e.target.value)}
                placeholder="Why did this control fail?"
                className="w-full px-3 py-2 text-sm text-slate-900 border border-slate-300 rounded-lg"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="f-impact" className="block text-xs font-semibold text-slate-700">
                Business Impact
              </label>
              <textarea
                id="f-impact"
                rows={2}
                value={businessImpact}
                onChange={(e) => setBusinessImpact(e.target.value)}
                placeholder="What is the risk to users or data?"
                className="w-full px-3 py-2 text-sm text-slate-900 border border-slate-300 rounded-lg"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="f-remediation" className="block text-xs font-semibold text-slate-700">
              Remediation Guidance
            </label>
            <textarea
              id="f-remediation"
              rows={2}
              value={remediation}
              onChange={(e) => setRemediation(e.target.value)}
              placeholder="Describe the secure coding fix..."
              className="w-full px-3 py-2 text-sm text-slate-900 border border-slate-300 rounded-lg"
            />
          </div>

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg cursor-pointer"
            >
              Save Sanitized Finding
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
