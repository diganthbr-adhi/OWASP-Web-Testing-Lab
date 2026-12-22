import { useState } from 'react';
import { AlertTriangle, CheckCircle2, ClipboardCheck, ShieldCheck } from 'lucide-react';
import { Finding, FindingStatus } from '../types/lab';
import { CodeComparison } from './CodeComparison';

interface LabStageAccessControlProps {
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

interface MockActor {
  id: string;
  label: string;
  role: 'analyst' | 'admin';
  tenantId: string;
}

interface MockRecord {
  id: string;
  title: string;
  ownerId: string;
  tenantId: string;
  adminOnly?: boolean;
}

const ACTORS: MockActor[] = [
  { id: 'user-a', label: 'Synthetic User A (analyst · org-alpha)', role: 'analyst', tenantId: 'org-alpha' },
  { id: 'user-b', label: 'Synthetic User B (analyst · org-beta)', role: 'analyst', tenantId: 'org-beta' },
  { id: 'user-admin', label: 'Synthetic Admin (admin · org-alpha)', role: 'admin', tenantId: 'org-alpha' },
];

const RECORDS: MockRecord[] = [
  { id: 'doc-101', title: 'Q4 Alpha Compliance Draft', ownerId: 'user-a', tenantId: 'org-alpha' },
  { id: 'doc-102', title: 'Beta Vendor Security Review', ownerId: 'user-b', tenantId: 'org-beta' },
  { id: 'doc-103', title: 'Alpha Retention Schedule', ownerId: 'user-a', tenantId: 'org-alpha' },
  { id: 'audit-summary', title: 'Admin Audit Summary Export', ownerId: 'user-admin', tenantId: 'org-alpha', adminOnly: true },
];

interface AccessCheckOutput {
  record: MockRecord;
  actor: MockActor;
  statusCode: number;
  expectedCode: number;
  authorizedByPolicy: boolean;
  defectExposed: boolean;
  trace: string;
  targetFindingId: 'F-03' | 'F-04';
}

export function LabStageAccessControl({
  findings,
  onCaptureProof,
  onInspectFinding,
}: LabStageAccessControlProps) {
  const [selectedActorId, setSelectedActorId] = useState<string>('user-a');
  const [enforceOwnership, setEnforceOwnership] = useState(false);
  const [enforceRole, setEnforceRole] = useState(false);
  const [lastOutput, setLastOutput] = useState<AccessCheckOutput | null>(null);
  const [captured, setCaptured] = useState(false);

  const actor = ACTORS.find((a) => a.id === selectedActorId) ?? ACTORS[0];
  const f03 = findings.find((f) => f.id === 'F-03');
  const f04 = findings.find((f) => f.id === 'F-04');

  const evaluateRequest = (record: MockRecord) => {
    const policyAllows = record.adminOnly
      ? actor.role === 'admin'
      : actor.role === 'admin' || (record.ownerId === actor.id && record.tenantId === actor.tenantId);

    const serverAllows = record.adminOnly
      ? enforceRole
        ? actor.role === 'admin'
        : true
      : enforceOwnership
      ? actor.role === 'admin' || (record.ownerId === actor.id && record.tenantId === actor.tenantId)
      : true;

    const statusCode = serverAllows ? 200 : 403;
    const expectedCode = policyAllows ? 200 : 403;
    const defectExposed = statusCode === 200 && expectedCode === 403;
    const endpoint = record.adminOnly
      ? '/lab/api/admin/audit-summary'
      : `/lab/api/documents/${record.id}`;

    const trace = [
      `GET ${endpoint} HTTP/1.1`,
      `Actor: ${actor.id} (role: ${actor.role}, tenant: ${actor.tenantId})`,
      `Controls: ownership=${enforceOwnership ? 'enforced' : 'off'}, rbac=${enforceRole ? 'enforced' : 'off'}`,
      `HTTP/1.1 ${statusCode} ${statusCode === 200 ? 'OK' : 'Forbidden'} (Expected: ${expectedCode})`,
      defectExposed
        ? `Result: Unauthorized cross-scope read allowed [record body redacted]`
        : statusCode === 403
        ? `Result: Request denied by server-side authorization policy`
        : `Result: Authorized read permitted for owner/role`,
    ].join('\n');

    setLastOutput({
      record,
      actor,
      statusCode,
      expectedCode,
      authorizedByPolicy: policyAllows,
      defectExposed,
      trace,
      targetFindingId: record.adminOnly ? 'F-04' : 'F-03',
    });
    setCaptured(false);
  };

  const handleCapture = () => {
    if (!lastOutput) return;
    const outcome = lastOutput.defectExposed ? 'Vulnerable' : 'Hardened';
    const summary = lastOutput.defectExposed
      ? `${lastOutput.actor.id} retrieved ${lastOutput.record.id} (${lastOutput.record.tenantId}) without authorization.`
      : `Verified ${lastOutput.statusCode} response matches policy for ${lastOutput.actor.id} requesting ${lastOutput.record.id}.`;
    onCaptureProof(lastOutput.targetFindingId, summary, lastOutput.trace, 0, outcome);
    setCaptured(true);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div className="space-y-1 max-w-2xl">
          <p className="text-xs font-medium text-slate-500">02 · A01:2021 Broken Access Control</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Access Control &amp; Ownership Lab</h1>
          <p className="text-sm text-slate-600 leading-relaxed">
            Switch between synthetic user roles and request records across tenant boundaries. Compare behavior when ownership and role checks run server-side versus relying on UI hiding alone.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => {
              setEnforceOwnership(false);
              setEnforceRole(false);
              setLastOutput(null);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              !enforceOwnership && !enforceRole
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Checks Off
          </button>
          <button
            type="button"
            onClick={() => {
              setEnforceOwnership(true);
              setEnforceRole(true);
              setLastOutput(null);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              enforceOwnership && enforceRole
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Enforce Both
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="actor-select" className="block text-xs font-semibold text-slate-700">
                  Active Synthetic Account
                </label>
                <select
                  id="actor-select"
                  value={selectedActorId}
                  onChange={(e) => {
                    setSelectedActorId(e.target.value);
                    setLastOutput(null);
                  }}
                  className="w-full px-3 py-2 text-sm text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
                >
                  {ACTORS.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-2 pt-0.5">
                <p className="text-xs font-semibold text-slate-700">Server-Side Middleware</p>
                <div className="flex flex-col gap-2">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={enforceOwnership}
                      onChange={(e) => {
                        setEnforceOwnership(e.target.checked);
                        setLastOutput(null);
                      }}
                      className="h-4 w-4 accent-blue-700 cursor-pointer"
                    />
                    <span>Verify record owner &amp; tenant ID</span>
                  </label>
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={enforceRole}
                      onChange={(e) => {
                        setEnforceRole(e.target.checked);
                        setLastOutput(null);
                      }}
                      className="h-4 w-4 accent-blue-700 cursor-pointer"
                    />
                    <span>Require admin role on audit route</span>
                  </label>
                </div>
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-200 rounded-lg">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-600">
                  <tr>
                    <th className="py-2.5 px-3">Record</th>
                    <th className="py-2.5 px-3">Owner / Scope</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {RECORDS.map((record) => {
                    const isAllowedByPolicy = record.adminOnly
                      ? actor.role === 'admin'
                      : actor.role === 'admin' ||
                        (record.ownerId === actor.id && record.tenantId === actor.tenantId);

                    return (
                      <tr key={record.id} className="hover:bg-slate-50/70 transition-colors">
                        <td className="py-2.5 px-3">
                          <div className="font-medium text-slate-900">{record.title}</div>
                          <div className="text-xs font-mono text-slate-500">{record.id}</div>
                        </td>
                        <td className="py-2.5 px-3 text-xs text-slate-600">
                          <div>{record.adminOnly ? 'admin role only' : `${record.ownerId} · ${record.tenantId}`}</div>
                          <div className={isAllowedByPolicy ? 'text-emerald-700' : 'text-slate-500'}>
                            {isAllowedByPolicy ? 'Authorized for actor' : 'Out of scope for actor'}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            type="button"
                            onClick={() => evaluateRequest(record)}
                            className="px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                          >
                            Test Request
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {lastOutput ? (
            <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {lastOutput.defectExposed ? (
                    <AlertTriangle className="h-4 w-4 text-rose-700" aria-hidden="true" />
                  ) : lastOutput.statusCode === 403 ? (
                    <ShieldCheck className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                  )}
                  <h3 className="text-sm font-semibold text-slate-900">
                    HTTP {lastOutput.statusCode} ·{' '}
                    {lastOutput.defectExposed
                      ? 'Broken Access Control Confirmed'
                      : lastOutput.statusCode === 403
                      ? 'Unauthorized Access Blocked'
                      : 'Authorized Access Allowed'}
                  </h3>
                </div>
                <span className="text-xs font-mono text-slate-500 tabular-nums">
                  Target: {lastOutput.targetFindingId}
                </span>
              </div>

              <pre className="p-3.5 text-xs font-mono leading-relaxed text-slate-800 bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
                {lastOutput.trace}
              </pre>

              <button
                type="button"
                onClick={handleCapture}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {captured
                    ? `Saved to ${lastOutput.targetFindingId}`
                    : `Save Proof to ${lastOutput.targetFindingId}`}
                </span>
              </button>
            </div>
          ) : (
            <div className="bg-white border border-slate-200 border-dashed rounded-xl p-6 text-center space-y-1.5">
              <p className="text-sm font-medium text-slate-700">Select any synthetic record to test authorization</p>
              <p className="text-xs text-slate-500">
                Try requesting <span className="font-mono">doc-102</span> or <span className="font-mono">audit-summary</span> as Synthetic User A.
              </p>
            </div>
          )}
        </section>

        <aside className="xl:col-span-5 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Linked Findings</h2>
            <div className="divide-y divide-slate-100">
              {[f03, f04].filter((item): item is Finding => Boolean(item)).map((finding) => (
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
                        finding.status === FindingStatus.Remediated ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {finding.status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">{finding.businessImpact}</p>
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

          {f03 && (
            <div className="bg-white border border-slate-200 rounded-xl p-5">
              <CodeComparison example={f03.codeExample} compact />
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
