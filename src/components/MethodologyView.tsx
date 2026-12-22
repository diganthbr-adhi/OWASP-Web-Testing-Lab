import { useState } from 'react';
import { sanitizeEvidence } from '../utils/sanitizer';

const REDACTION_POLICY = [
  { pattern: 'JWT / Bearer Tokens', mask: 'Bearer [REDACTED_TOKEN] / [REDACTED_JWT]', rationale: 'Prevents session replay from exported reports.' },
  { pattern: 'Session Cookie Values', mask: 'session_id=[REDACTED_SESSION]', rationale: 'Avoids sharing live or reusable auth identifiers.' },
  { pattern: 'Passwords / API Keys', mask: 'key=[REDACTED]', rationale: 'Eliminates credential leakage in documentation.' },
  { pattern: 'Email Addresses', mask: '[REDACTED_EMAIL]', rationale: 'Protects personal contact details and user lists.' },
  { pattern: 'Non-Loopback IPv4', mask: '[REDACTED_IP]', rationale: 'Avoids exposing internal or external target hosts.' },
];

const METHODOLOGY_STEPS = [
  {
    step: '01. Define Authorized Scope',
    detail: 'All exercises operate exclusively inside this local, synthetic training workbench with mock actors and records. Never run probes against systems without explicit written authorization.',
  },
  {
    step: '02. Test Core OWASP Controls',
    detail: 'Evaluate authentication policies (A07), server-side object/role access control (A01), output encoding and query binding (A03), and browser hardening headers (A05).',
  },
  {
    step: '03. Capture Minimal Proof',
    detail: 'Record the smallest HTTP header diff, authorization status mismatch, or escaping check needed to reproduce the issue—never bulk records or reusable credentials.',
  },
  {
    step: '04. Connect Cause to Remediation',
    detail: 'Pair every confirmed finding with root cause, business impact, and a concrete secure coding fix verified by re-running the lab check.',
  },
];

export function MethodologyView() {
  const [sample, setSample] = useState(
    'GET /lab/auth/check\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcdef12\nCookie: session_id=abc987xyz\nUser: analyst@example.org from 10.24.18.9'
  );

  const result = sanitizeEvidence(sample);

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-5 max-w-2xl space-y-1">
        <p className="text-xs font-medium text-slate-500">Rules of Engagement &amp; Redaction Policy</p>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Testing Methodology</h1>
        <p className="text-sm text-slate-600 leading-relaxed">
          Document reproducible web security findings responsibly by capturing minimal proof, stripping reusable targets or tokens, and linking every issue to a verifiable fix.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {METHODOLOGY_STEPS.map((item) => (
          <div key={item.step} className="bg-white border border-slate-200 rounded-xl p-5 space-y-1.5">
            <h2 className="text-sm font-semibold text-slate-900">{item.step}</h2>
            <p className="text-sm text-slate-600 leading-relaxed">{item.detail}</p>
          </div>
        ))}
      </div>

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50">
          <h2 className="text-sm font-semibold text-slate-900">Automatic Sanitization Rules</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 text-xs font-medium text-slate-600">
              <tr>
                <th className="py-2.5 px-5">Sensitive Data Type</th>
                <th className="py-2.5 px-5">Replacement Mask</th>
                <th className="py-2.5 px-5">Why It Matters</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {REDACTION_POLICY.map((row) => (
                <tr key={row.pattern}>
                  <td className="py-3 px-5 font-medium text-slate-900">{row.pattern}</td>
                  <td className="py-3 px-5 font-mono text-xs text-slate-700">{row.mask}</td>
                  <td className="py-3 px-5 text-xs text-slate-600">{row.rationale}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">Test Evidence Redactor</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Paste a sample HTTP snippet below (uses synthetic values by default) to confirm sensitive items are scrubbed before reporting.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label htmlFor="redact-input" className="block text-xs font-medium text-slate-700">
              Raw Synthetic Input
            </label>
            <textarea
              id="redact-input"
              rows={5}
              value={sample}
              onChange={(e) => setSample(e.target.value)}
              className="w-full p-3 text-xs font-mono text-slate-800 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            />
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-700">Sanitized Output</span>
              <span className="text-emerald-700 font-medium tabular-nums">
                {result.total} item(s) masked
              </span>
            </div>
            <pre className="p-3 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-lg min-h-[106px] overflow-x-auto whitespace-pre-wrap">
              {result.sanitized}
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
}
