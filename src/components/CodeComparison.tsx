import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { CodeExample } from '../types/lab';

interface CodeComparisonProps {
  example: CodeExample;
  compact?: boolean;
}

export function CodeComparison({ example, compact = false }: CodeComparisonProps) {
  const [copiedSide, setCopiedSide] = useState<'vulnerable' | 'remediated' | null>(null);

  const handleCopy = async (side: 'vulnerable' | 'remediated', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSide(side);
      window.setTimeout(() => setCopiedSide(null), 1600);
    } catch {
      setCopiedSide(null);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-semibold text-slate-800">{example.label}</p>
        <span className="text-xs font-mono text-slate-500">{example.language}</span>
      </div>

      <div className={`grid gap-3 ${compact ? 'grid-cols-1' : 'grid-cols-1 lg:grid-cols-2'}`}>
        <div className="border border-rose-200 bg-rose-50/40 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between px-3 py-2 border-b border-rose-200 bg-rose-50/70">
            <span className="text-xs font-medium text-rose-800">Vulnerable Pattern</span>
            <button
              type="button"
              onClick={() => handleCopy('vulnerable', example.vulnerable)}
              className="inline-flex items-center gap-1 text-xs font-medium text-rose-800 hover:text-rose-950 transition-colors cursor-pointer"
              aria-label="Copy vulnerable pattern"
            >
              {copiedSide === 'vulnerable' ? (
                <>
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <pre className="p-3 text-xs font-mono leading-relaxed text-slate-800 overflow-x-auto whitespace-pre">
            {example.vulnerable}
          </pre>
        </div>

        <div className="border border-emerald-200 bg-emerald-50/40 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between px-3 py-2 border-b border-emerald-200 bg-emerald-50/70">
            <span className="text-xs font-medium text-emerald-800">Secure Coding Fix</span>
            <button
              type="button"
              onClick={() => handleCopy('remediated', example.remediated)}
              className="inline-flex items-center gap-1 text-xs font-medium text-emerald-800 hover:text-emerald-950 transition-colors cursor-pointer"
              aria-label="Copy secure coding fix"
            >
              {copiedSide === 'remediated' ? (
                <>
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <pre className="p-3 text-xs font-mono leading-relaxed text-slate-800 overflow-x-auto whitespace-pre">
            {example.remediated}
          </pre>
        </div>
      </div>
    </div>
  );
}
