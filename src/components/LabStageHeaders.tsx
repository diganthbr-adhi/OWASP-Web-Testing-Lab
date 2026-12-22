import { useState } from 'react';
import { AlertTriangle, CheckCircle2, ClipboardCheck } from 'lucide-react';
import { Finding, FindingStatus } from '../types/lab';
import { CodeComparison } from './CodeComparison';

interface LabStageHeadersProps {
  findings: Finding[];
  onCaptureProof: (
    findingId: string,
    summary: string,
    sanitizedTrace: string,
    redactionCount: number,
    outcome: 'Vulnerable' | 'Hardened'
  ) => void;
  onInspectFinding: (findingId: string) => void;
}

interface HeaderRule {
  key: string;
  name: string;
  recommendedValue: string;
  purpose: string;
  findingId: 'F-07' | 'F-08';
  defaultEnabled: boolean;
}

const HEADER_RULES: HeaderRule[] = [
  {
    key: 'csp',
    name: 'Content-Security-Policy',
    recommendedValue: "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
    purpose: 'Restricts script, style, and frame sources to limit unauthorized client-side execution.',
    findingId: 'F-07',
    defaultEnabled: false,
  },
  {
    key: 'xfo',
    name: 'X-Frame-Options',
    recommendedValue: 'DENY',
    purpose: 'Prevents legacy browsers from embedding sensitive pages inside unauthorized frames.',
    findingId: 'F-07',
    defaultEnabled: false,
  },
  {
    key: 'hsts',
    name: 'Strict-Transport-Security',
    recommendedValue: 'max-age=31536000; includeSubDomains',
    purpose: 'Instructs browsers to enforce HTTPS on future visits to reduce downgrade risk.',
    findingId: 'F-08',
    defaultEnabled: true,
  },
  {
    key: 'nosniff',
    name: 'X-Content-Type-Options',
    recommendedValue: 'nosniff',
    purpose: 'Stops browsers from guessing MIME types away from the declared Content-Type.',
    findingId: 'F-08',
    defaultEnabled: true,
  },
  {
    key: 'referrer',
    name: 'Referrer-Policy',
    recommendedValue: 'strict-origin-when-cross-origin',
    purpose: 'Prevents leaking full URL paths or query parameters to third-party origins.',
    findingId: 'F-08',
    defaultEnabled: true,
  },
  {
    key: 'permissions',
    name: 'Permissions-Policy',
    recommendedValue: 'camera=(), microphone=(), geolocation=()',
    purpose: 'Disables unnecessary browser APIs by default under least-privilege principles.',
    findingId: 'F-08',
    defaultEnabled: true,
  },
];

export function LabStageHeaders({
  findings,
  onCaptureProof,
  onInspectFinding,
}: LabStageHeadersProps) {
  const [enabled, setEnabled] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(HEADER_RULES.map((h) => [h.key, h.defaultEnabled]))
  );
  const [capturedFor, setCapturedFor] = useState<string | null>(null);

  const f07 = findings.find((f) => f.id === 'F-07');
  const f08 = findings.find((f) => f.id === 'F-08');

  const presentCount = HEADER_RULES.filter((h) => enabled[h.key]).length;
  const f07AllPass = HEADER_RULES.filter((h) => h.findingId === 'F-07').every((h) => enabled[h.key]);
  const f08AllPass = HEADER_RULES.filter((h) => h.findingId === 'F-08').every((h) => enabled[h.key]);

  const setProfile = (mode: 'baseline' | 'hardened') => {
    const next = Object.fromEntries(
      HEADER_RULES.map((h) => [h.key, mode === 'hardened' ? true : h.defaultEnabled])
    );
    setEnabled(next);
    setCapturedFor(null);
  };

  const buildTrace = (target: 'F-07' | 'F-08') => {
    const scoped = HEADER_RULES.filter((h) => h.findingId === target);
    const lines = ['HTTP/1.1 200 OK (Simulated Response Profile)'];
    for (const h of scoped) {
      lines.push(enabled[h.key] ? `${h.name}: ${h.recommendedValue}` : `[MISSING] ${h.name}`);
    }
    return lines.join('\n');
  };

  const handleCapture = (target: 'F-07' | 'F-08') => {
    const allPass = target === 'F-07' ? f07AllPass : f08AllPass;
    const missing = HEADER_RULES.filter((h) => h.findingId === target && !enabled[h.key]).map(
      (h) => h.name
    );
    const summary = allPass
      ? `All ${target === 'F-07' ? 'CSP/framing' : 'transport/browser'} headers verified present in lab response.`
      : `Response audit flagged missing header(s): ${missing.join(', ')}.`;

    onCaptureProof(target, summary, buildTrace(target), 0, allPass ? 'Hardened' : 'Vulnerable');
    setCapturedFor(target);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div className="space-y-1 max-w-2xl">
          <p className="text-xs font-medium text-slate-500">04 · A05:2021 Security Misconfiguration</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Security Headers Audit Lab</h1>
          <p className="text-sm text-slate-600 leading-relaxed">
            Toggle HTTP response headers on the local edge profile to inspect missing defense-in-depth protections and update findings F-07 and F-08.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setProfile('baseline')}
            className="px-3 py-1.5 text-xs font-medium rounded-md text-slate-700 hover:text-slate-900 hover:bg-white/80 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Baseline Profile
          </button>
          <button
            type="button"
            onClick={() => setProfile('hardened')}
            className="px-3 py-1.5 text-xs font-medium rounded-md text-slate-700 hover:text-slate-900 hover:bg-white/80 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Enable All
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-200 bg-slate-50">
              <h2 className="text-sm font-semibold text-slate-900">Simulated Response Headers</h2>
              <span className="text-xs font-mono text-slate-600 tabular-nums">
                {presentCount}/{HEADER_RULES.length} enabled
              </span>
            </div>

            <div className="divide-y divide-slate-100">
              {HEADER_RULES.map((header) => {
                const active = Boolean(enabled[header.key]);
                return (
                  <label
                    key={header.key}
                    className="flex items-start justify-between gap-4 px-5 py-3.5 cursor-pointer hover:bg-slate-50/70 transition-colors"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold font-mono text-slate-900">
                          {header.name}
                        </span>
                        <span className="text-xs text-slate-400">·</span>
                        <span className="text-xs text-slate-500">{header.findingId}</span>
                      </div>
                      <p className="text-xs text-slate-600">{header.purpose}</p>
                      <p className="text-xs font-mono text-slate-500 break-all">
                        {active ? header.recommendedValue : 'Header omitted from response'}
                      </p>
                    </div>
                    <div className="flex items-center gap-2.5 shrink-0 pt-0.5">
                      <span
                        className={`text-xs font-medium whitespace-nowrap ${
                          active ? 'text-emerald-700' : 'text-rose-700'
                        }`}
                      >
                        {active ? 'Present' : 'Missing'}
                      </span>
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={(e) => {
                          setEnabled((prev) => ({ ...prev, [header.key]: e.target.checked }));
                          setCapturedFor(null);
                        }}
                        className="h-4 w-4 accent-blue-700 cursor-pointer"
                      />
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {presentCount === HEADER_RULES.length ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
                )}
                <h3 className="text-sm font-semibold text-slate-900">Generated HTTP Header Block</h3>
              </div>
              <span className="text-xs text-slate-500">Zero secrets exposed</span>
            </div>

            <pre className="p-3.5 text-xs font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
              {[
                'HTTP/1.1 200 OK',
                'Content-Type: text/html; charset=utf-8',
                ...HEADER_RULES.map((h) =>
                  enabled[h.key] ? `${h.name}: ${h.recommendedValue}` : `[MISSING] ${h.name}`
                ),
              ].join('\n')}
            </pre>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => handleCapture('F-07')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{capturedFor === 'F-07' ? 'Saved to F-07' : 'Save Proof to F-07'}</span>
              </button>
              <button
                type="button"
                onClick={() => handleCapture('F-08')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{capturedFor === 'F-08' ? 'Saved to F-08' : 'Save Proof to F-08'}</span>
              </button>
            </div>
          </div>
        </section>

        <aside className="xl:col-span-5 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Linked Findings</h2>
            <div className="divide-y divide-slate-100">
              {[f07, f08].filter((item): item is Finding => Boolean(item)).map((finding) => (
                <div key={finding.id} className="py-3 first:pt-0 last:pb-0 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="text-xs font-mono text-slate-500">
                        {finding.id} · {finding.cwe}
                      </p>
                      <p className="text-sm font-medium text-slate-900">{finding.title}</p>
                    </div>
                    <span
                      className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                        finding.status === FindingStatus.Remediated
                          ? 'text-emerald-700'
                          : 'text-rose-700'
                      }`}
                    >
                      {finding.status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">{finding.remediation}</p>
                  <button
                    type="button"
                    onClick={() => onInspectFinding(finding.id)}
                    className="text-xs font-medium text-blue-700 hover:text-blue-900 hover:underline cursor-pointer"
                  >
                    Open full finding details
                  </button>
                </div>
              ))}
            </div>
          </div>

          {f07 && (
            <div className="bg-white border border-slate-200 rounded-xl p-5">
              <CodeComparison example={f07.codeExample} compact />
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
