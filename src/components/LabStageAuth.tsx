import { useState } from 'react';
import { AlertTriangle, CheckCircle2, ClipboardCheck, Play, RotateCcw } from 'lucide-react';
import { Finding, FindingStatus } from '../types/lab';
import { sanitizeEvidence } from '../utils/sanitizer';
import { CodeComparison } from './CodeComparison';

interface LabStageAuthProps {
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

interface AuthResult {
  checks: {
    name: string;
    passed: boolean;
    detail: string;
  }[];
  cookieHeader: string;
  knownUserResponse: string;
  unknownUserResponse: string;
  sixthAttemptStatus: string;
  outcome: 'Vulnerable' | 'Hardened';
  rawTrace: string;
}

export function LabStageAuth({
  findings,
  onCaptureProof,
  onInspectFinding,
}: LabStageAuthProps) {
  const [httpOnly, setHttpOnly] = useState(false);
  const [secureFlag, setSecureFlag] = useState(false);
  const [sameSite, setSameSite] = useState(false);
  const [genericErrors, setGenericErrors] = useState(false);
  const [rateLimit, setRateLimit] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [result, setResult] = useState<AuthResult | null>(null);
  const [capturedFor, setCapturedFor] = useState<string | null>(null);

  const f01 = findings.find((f) => f.id === 'F-01');
  const f02 = findings.find((f) => f.id === 'F-02');

  const applyPreset = (mode: 'baseline' | 'hardened') => {
    const val = mode === 'hardened';
    setHttpOnly(val);
    setSecureFlag(val);
    setSameSite(val);
    setGenericErrors(val);
    setRateLimit(val);
    setMfaRequired(val);
    setResult(null);
    setCapturedFor(null);
  };

  const runCheck = () => {
    const cookieParts = ['session_id=sim_8a9f2d7c1e4b', 'Path=/'];
    if (httpOnly) cookieParts.push('HttpOnly');
    if (secureFlag) cookieParts.push('Secure');
    if (sameSite) cookieParts.push('SameSite=Lax');
    const cookieHeader = `Set-Cookie: ${cookieParts.join('; ')}`;

    const knownUserResponse = genericErrors
      ? 'HTTP 401 — "Invalid email or password."'
      : 'HTTP 401 — "Incorrect password for analyst@example.local"';
    const unknownUserResponse = genericErrors
      ? 'HTTP 401 — "Invalid email or password."'
      : 'HTTP 401 — "Account not found"';
    const sixthAttemptStatus = rateLimit
      ? 'HTTP 429 — Too Many Requests (Retry-After: 60s)'
      : 'HTTP 401 — Accepted without delay or lockout';

    const cookiePass = httpOnly && secureFlag && sameSite;
    const authPolicyPass = genericErrors && rateLimit && mfaRequired;

    const checks = [
      {
        name: 'Cookie Script & Transport Flags',
        passed: cookiePass,
        detail: cookiePass
          ? 'HttpOnly, Secure, and SameSite=Lax are present.'
          : 'One or more protective cookie flags are missing.',
      },
      {
        name: 'Generic Login Error Responses',
        passed: genericErrors,
        detail: genericErrors
          ? 'Identical error message returned for known and unknown accounts.'
          : 'Different error responses reveal whether an email exists.',
      },
      {
        name: 'Failed Attempt Rate Limiting',
        passed: rateLimit,
        detail: rateLimit
          ? 'Lockout/backoff triggered after 5 failed attempts.'
          : '6+ rapid attempts accepted with no throttling.',
      },
      {
        name: 'MFA Enforcement',
        passed: mfaRequired,
        detail: mfaRequired
          ? 'Second-factor challenge required before issuing full session.'
          : 'Password-only authentication permits single-factor access.',
      },
    ];

    const rawTrace = [
      'POST /lab/auth/login HTTP/1.1',
      cookieHeader,
      `Known account check:   ${knownUserResponse}`,
      `Unknown account check: ${unknownUserResponse}`,
      `Burst attempt #6:      ${sixthAttemptStatus}`,
      `MFA challenge:         ${mfaRequired ? 'Required (TOTP/Passkey)' : 'Disabled'}`,
    ].join('\n');

    setResult({
      checks,
      cookieHeader,
      knownUserResponse,
      unknownUserResponse,
      sixthAttemptStatus,
      outcome: cookiePass && authPolicyPass ? 'Hardened' : 'Vulnerable',
      rawTrace,
    });
    setCapturedFor(null);
  };

  const handleCapture = (findingId: 'F-01' | 'F-02') => {
    if (!result) return;
    const redacted = sanitizeEvidence(result.rawTrace);
    const cookiePassed = httpOnly && secureFlag && sameSite;
    const enumPassed = genericErrors && rateLimit;
    const outcome =
      findingId === 'F-01'
        ? cookiePassed
          ? 'Hardened'
          : 'Vulnerable'
        : enumPassed
        ? 'Hardened'
        : 'Vulnerable';
    const summary =
      findingId === 'F-01'
        ? cookiePassed
          ? 'Verified HttpOnly, Secure, and SameSite=Lax on simulated login cookie.'
          : 'Simulated login cookie omitted one or more required security flags.'
        : enumPassed
        ? 'Verified identical 401 responses and 429 throttling on repeated failed attempts.'
        : 'Simulated login flow exposed enumerating responses or lacked rate limiting.';

    onCaptureProof(findingId, summary, redacted.sanitized, redacted.total, outcome);
    setCapturedFor(findingId);
  };

  const controls = [
    {
      key: 'httpOnly',
      label: 'HttpOnly cookie attribute',
      hint: 'Prevents client-side JavaScript from reading the session cookie.',
      checked: httpOnly,
      onChange: setHttpOnly,
    },
    {
      key: 'secure',
      label: 'Secure cookie attribute',
      hint: 'Restricts cookie transmission strictly to HTTPS connections.',
      checked: secureFlag,
      onChange: setSecureFlag,
    },
    {
      key: 'sameSite',
      label: 'SameSite=Lax attribute',
      hint: 'Reduces cross-site request forgery exposure on state-changing routes.',
      checked: sameSite,
      onChange: setSameSite,
    },
    {
      key: 'generic',
      label: 'Generic error messages',
      hint: 'Returns identical responses for valid and nonexistent accounts.',
      checked: genericErrors,
      onChange: setGenericErrors,
    },
    {
      key: 'rateLimit',
      label: 'Rate limit & lockout backoff',
      hint: 'Throttles login bursts with HTTP 429 after 5 failed tries.',
      checked: rateLimit,
      onChange: setRateLimit,
    },
    {
      key: 'mfa',
      label: 'Require MFA challenge',
      hint: 'Adds phishing-resistant second factor before session elevation.',
      checked: mfaRequired,
      onChange: setMfaRequired,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div className="space-y-1 max-w-2xl">
          <p className="text-xs font-medium text-slate-500">01 · A07:2021 Identification &amp; Authentication Failures</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Authentication Control Lab</h1>
          <p className="text-sm text-slate-600 leading-relaxed">
            Toggle simulated session cookie attributes and login protections on the local mock endpoint, run a check, and capture redacted proof into findings F-01 and F-02.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => applyPreset('baseline')}
            className="px-3 py-1.5 text-xs font-medium rounded-md text-slate-700 hover:text-slate-900 hover:bg-white/80 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Load Baseline
          </button>
          <button
            type="button"
            onClick={() => applyPreset('hardened')}
            className="px-3 py-1.5 text-xs font-medium rounded-md text-slate-700 hover:text-slate-900 hover:bg-white/80 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Load Hardened
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-slate-900">Local Auth Policy Controls</h2>
              <button
                type="button"
                onClick={() => applyPreset('baseline')}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Reset</span>
              </button>
            </div>

            <div className="divide-y divide-slate-100">
              {controls.map((control) => (
                <label
                  key={control.key}
                  className="flex items-start justify-between gap-4 py-3 first:pt-1 last:pb-1 cursor-pointer"
                >
                  <div className="space-y-0.5">
                    <span className="block text-sm font-medium text-slate-900">{control.label}</span>
                    <span className="block text-xs text-slate-500">{control.hint}</span>
                  </div>
                  <input
                    type="checkbox"
                    checked={control.checked}
                    onChange={(e) => {
                      control.onChange(e.target.checked);
                      setCapturedFor(null);
                    }}
                    className="mt-1 h-4 w-4 accent-blue-700 rounded cursor-pointer shrink-0"
                  />
                </label>
              ))}
            </div>

            <div className="pt-2 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={runCheck}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                <span>Run Authentication Check</span>
              </button>
              <span className="text-xs text-slate-500">Runs locally against synthetic login data</span>
            </div>
          </div>

          {result ? (
            <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  {result.outcome === 'Hardened' ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
                  )}
                  <h3 className="text-sm font-semibold text-slate-900">
                    Check Result: {result.outcome === 'Hardened' ? 'All Controls Passing' : 'Issues Detected'}
                  </h3>
                </div>
                <span className="text-xs font-mono text-slate-500 tabular-nums">
                  {result.checks.filter((c) => c.passed).length}/{result.checks.length} passed
                </span>
              </div>

              <div className="divide-y divide-slate-100 border-t border-b border-slate-100">
                {result.checks.map((chk) => (
                  <div key={chk.name} className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 py-2.5 text-sm">
                    <div className="space-y-0.5">
                      <p className="font-medium text-slate-900">{chk.name}</p>
                      <p className="text-xs text-slate-600">{chk.detail}</p>
                    </div>
                    <span
                      className={`text-xs font-semibold whitespace-nowrap shrink-0 ${
                        chk.passed ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {chk.passed ? 'Pass' : 'Fail'}
                    </span>
                  </div>
                ))}
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <p className="text-xs font-semibold text-slate-700">Sanitized HTTP Trace Preview</p>
                  <span className="text-xs text-slate-500">
                    Auto-redacted {sanitizeEvidence(result.rawTrace).total} sensitive item(s)
                  </span>
                </div>
                <pre className="p-3.5 text-xs font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
                  {sanitizeEvidence(result.rawTrace).sanitized}
                </pre>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => handleCapture('F-01')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{capturedFor === 'F-01' ? 'Saved to F-01' : 'Save Proof to F-01'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleCapture('F-02')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{capturedFor === 'F-02' ? 'Saved to F-02' : 'Save Proof to F-02'}</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="bg-white border border-slate-200 border-dashed rounded-xl p-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-700">No check executed yet</p>
              <p className="text-xs text-slate-500">
                Choose baseline or hardened settings above, then run the authentication check to inspect sanitized proof.
              </p>
            </div>
          )}
        </section>

        <aside className="xl:col-span-5 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Linked Findings</h2>
            <div className="divide-y divide-slate-100">
              {[f01, f02].filter((item): item is Finding => Boolean(item)).map((finding) => (
                <div key={finding.id} className="py-3 first:pt-0 last:pb-0 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="text-xs font-mono text-slate-500">
                        {finding.id} · {finding.cwe}
                      </p>
                      <p className="text-sm font-medium text-slate-900">{finding.title}</p>
                    </div>
                    <span
                      className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                        finding.status === FindingStatus.Remediated ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {finding.status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">{finding.rootCause}</p>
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

          {f01 && (
            <div className="bg-white border border-slate-200 rounded-xl p-5">
              <CodeComparison example={f01.codeExample} compact />
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
