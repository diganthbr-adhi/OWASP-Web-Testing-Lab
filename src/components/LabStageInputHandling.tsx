import { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, ClipboardCheck } from 'lucide-react';
import { Finding, FindingStatus } from '../types/lab';
import { describeSpecialCharacters, escapeHtmlEntities } from '../utils/sanitizer';
import { CodeComparison } from './CodeComparison';

interface LabStageInputHandlingProps {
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

type InputMode = 'encoding' | 'parameterized';

const BENIGN_SAMPLES: Record<InputMode, { label: string; value: string }[]> = {
  encoding: [
    { label: 'Harmless markup marker', value: '<note title="demo">status & check</note>' },
    { label: 'Quoted attribute text', value: 'review "item-42" > baseline' },
    { label: 'Plain text', value: 'Quarterly audit notes' },
  ],
  parameterized: [
    { label: 'Name with apostrophe', value: "O'Reilly" },
    { label: 'Delimiter marker', value: "sample'; -- benign check" },
    { label: 'Plain term', value: 'Compliance Report' },
  ],
};

export function LabStageInputHandling({
  findings,
  onCaptureProof,
  onInspectFinding,
}: LabStageInputHandlingProps) {
  const [mode, setMode] = useState<InputMode>('encoding');
  const [sampleInput, setSampleInput] = useState<string>(BENIGN_SAMPLES.encoding[0].value);
  const [safeControlEnabled, setSafeControlEnabled] = useState<boolean>(true);
  const [capturedFor, setCapturedFor] = useState<string | null>(null);

  const f05 = findings.find((f) => f.id === 'F-05');
  const f06 = findings.find((f) => f.id === 'F-06');
  const activeFinding = mode === 'encoding' ? f05 : f06;

  const specialChars = useMemo(() => describeSpecialCharacters(sampleInput), [sampleInput]);
  const escapedOutput = useMemo(() => escapeHtmlEntities(sampleInput), [sampleInput]);
  const hasQuoteOrSemicolon = useMemo(() => /['";]/.test(sampleInput), [sampleInput]);
  const hasMarkupChars = useMemo(() => /[<>"'&]/.test(sampleInput), [sampleInput]);

  const riskTriggered =
    !safeControlEnabled && (mode === 'encoding' ? hasMarkupChars : hasQuoteOrSemicolon);

  const handleModeSwitch = (nextMode: InputMode) => {
    setMode(nextMode);
    setSampleInput(BENIGN_SAMPLES[nextMode][0].value);
    setCapturedFor(null);
  };

  const handleCapture = () => {
    const findingId = mode === 'encoding' ? 'F-05' : 'F-06';
    const outcome = riskTriggered ? 'Vulnerable' : 'Hardened';
    const trace =
      mode === 'encoding'
        ? [
            `Synthetic marker: ${sampleInput}`,
            `Control mode:     ${safeControlEnabled ? 'HTML Entity Encoding (Safe)' : 'Unescaped Sink Simulation (Vulnerable)'}`,
            `Special chars:    ${specialChars.map((c) => `${c.char} (${c.count})`).join(', ') || 'none'}`,
            `Encoded output:   ${escapedOutput}`,
          ].join('\n')
        : [
            `Synthetic marker: ${sampleInput}`,
            `Control mode:     ${safeControlEnabled ? 'Parameterized Query (Safe)' : 'String Concatenation (Vulnerable)'}`,
            safeControlEnabled
              ? `Query template:   SELECT id, title FROM records WHERE title = $1\nBound params:     [${JSON.stringify(sampleInput)}]`
              : `Query string:     SELECT id, title FROM records WHERE title = '${sampleInput}'\nObservation:      Delimiter character alters quoted literal boundary`,
          ].join('\n');

    const summary =
      mode === 'encoding'
        ? riskTriggered
          ? 'Unescaped output mode flagged markup metacharacters in simulated template sink.'
          : 'Context-aware HTML encoding converted all special characters to literal entities.'
        : riskTriggered
        ? 'String-concatenated query builder exposed unescaped delimiter break risk.'
        : 'Parameterized statement isolated user input inside bound parameter array.';

    onCaptureProof(findingId, summary, trace, 0, outcome);
    setCapturedFor(findingId);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div className="space-y-1 max-w-2xl">
          <p className="text-xs font-medium text-slate-500">03 · A03:2021 Injection &amp; Output Encoding</p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Input Handling Inspector</h1>
          <p className="text-sm text-slate-600 leading-relaxed">
            Safely inspect how special characters behave under unencoded sinks versus safe output escaping and parameterized queries. No markup or database code is ever executed.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg shrink-0 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => handleModeSwitch('encoding')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              mode === 'encoding'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Output Encoding
          </button>
          <button
            type="button"
            onClick={() => handleModeSwitch('parameterized')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              mode === 'parameterized'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Query Binding
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="safe-input" className="block text-xs font-semibold text-slate-700">
                Benign Test Input (max 160 chars)
              </label>
              <input
                id="safe-input"
                type="text"
                maxLength={160}
                value={sampleInput}
                onChange={(e) => {
                  setSampleInput(e.target.value);
                  setCapturedFor(null);
                }}
                className="w-full px-3 py-2 text-sm font-mono text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
              />
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-xs text-slate-500">Samples:</span>
                {BENIGN_SAMPLES[mode].map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setSampleInput(sample.value);
                      setCapturedFor(null);
                    }}
                    className="text-xs font-medium text-blue-700 hover:text-blue-900 hover:underline cursor-pointer"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between gap-4 border-t border-slate-100 pt-4">
              <div>
                <p className="text-sm font-medium text-slate-900">
                  {mode === 'encoding'
                    ? 'Apply context-aware HTML entity encoding'
                    : 'Use parameterized query binding'}
                </p>
                <p className="text-xs text-slate-500">
                  {mode === 'encoding'
                    ? 'Escapes <, >, ", \', and & so input renders strictly as literal text.'
                    : 'Separates static SQL syntax from untrusted values in a parameter array.'}
                </p>
              </div>
              <input
                type="checkbox"
                checked={safeControlEnabled}
                onChange={(e) => {
                  setSafeControlEnabled(e.target.checked);
                  setCapturedFor(null);
                }}
                aria-label="Toggle secure input control"
                className="h-4 w-4 accent-blue-700 cursor-pointer shrink-0"
              />
            </div>

            <div className="space-y-3 border-t border-slate-100 pt-4">
              <div className="flex items-center gap-2">
                {riskTriggered ? (
                  <AlertTriangle className="h-4 w-4 text-rose-700" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                )}
                <h2 className="text-sm font-semibold text-slate-900">
                  {riskTriggered
                    ? mode === 'encoding'
                      ? 'Unencoded Metacharacters Flagged (Simulated)'
                      : 'Delimiter Break Risk Flagged (Simulated)'
                    : 'Input Safely Neutralized as Data'}
                </h2>
              </div>

              {mode === 'encoding' ? (
                <div className="space-y-3">
                  <div>
                    <p className="text-xs font-medium text-slate-600 mb-1">
                      {safeControlEnabled ? 'Encoded Text Output' : 'Unescaped Sink Preview (rendered safely as text)'}
                    </p>
                    <pre className="p-3 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
                      {safeControlEnabled ? escapedOutput : sampleInput}
                    </pre>
                  </div>

                  {specialChars.length > 0 && (
                    <div className="border border-slate-200 rounded-lg overflow-hidden">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                          <tr>
                            <th className="py-2 px-3">Char</th>
                            <th className="py-2 px-3">Escaped Entity</th>
                            <th className="py-2 px-3">Count</th>
                            <th className="py-2 px-3">Risk Context</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {specialChars.map((item) => (
                            <tr key={item.char}>
                              <td className="py-2 px-3 font-mono font-semibold text-slate-900">{item.char}</td>
                              <td className="py-2 px-3 font-mono text-slate-700">{item.escaped}</td>
                              <td className="py-2 px-3 font-mono tabular-nums text-slate-700">{item.count}</td>
                              <td className="py-2 px-3 text-slate-600">{item.reason}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-2">
                  <p className="text-xs font-medium text-slate-600">
                    {safeControlEnabled ? 'Parameterized Statement (Static SQL + Bound Parameter)' : 'String-Concatenated Statement (Unsafe)'}
                  </p>
                  <pre className="p-3 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
                    {safeControlEnabled
                      ? `SQL:    SELECT id, title FROM records WHERE title = $1\nParams: [${JSON.stringify(sampleInput)}]`
                      : `SQL:    SELECT id, title FROM records WHERE title = '${sampleInput}'`}
                  </pre>
                  {riskTriggered && (
                    <p className="text-xs text-rose-700">
                      Because quotes and punctuation sit directly inside the SQL string, the parser can mistake data for syntax.
                    </p>
                  )}
                </div>
              )}

              <div className="pt-1">
                <button
                  type="button"
                  onClick={handleCapture}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ClipboardCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {capturedFor === (mode === 'encoding' ? 'F-05' : 'F-06')
                      ? `Saved to ${mode === 'encoding' ? 'F-05' : 'F-06'}`
                      : `Save Proof to ${mode === 'encoding' ? 'F-05' : 'F-06'}`}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </section>

        <aside className="xl:col-span-5 space-y-5">
          {activeFinding && (
            <>
              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="text-xs font-mono text-slate-500">
                      {activeFinding.id} · {activeFinding.cwe}
                    </p>
                    <h2 className="text-sm font-semibold text-slate-900 mt-0.5">{activeFinding.title}</h2>
                  </div>
                  <span
                    className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                      activeFinding.status === FindingStatus.Remediated
                        ? 'text-emerald-700'
                        : 'text-rose-700'
                    }`}
                  >
                    {activeFinding.status}
                  </span>
                </div>
                <p className="text-xs text-slate-600 leading-relaxed">{activeFinding.rootCause}</p>
                <p className="text-xs text-slate-600 leading-relaxed">
                  <span className="font-semibold text-slate-800">Impact: </span>
                  {activeFinding.businessImpact}
                </p>
                <button
                  type="button"
                  onClick={() => onInspectFinding(activeFinding.id)}
                  className="text-xs font-medium text-blue-700 hover:text-blue-900 hover:underline cursor-pointer"
                >
                  Open full finding details
                </button>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <CodeComparison example={activeFinding.codeExample} compact />
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}
