import { useMemo, useState } from 'react';
import { Check, Copy, Download, X } from 'lucide-react';
import type { Finding } from '../types/lab';
import {
  downloadTextFile,
  exportFindingsToCsv,
  exportFindingsToJson,
  exportFindingsToMarkdown,
} from '../utils/sanitizer';

interface ExportModalProps {
  open: boolean;
  findings: Finding[];
  onClose: () => void;
}

type ExportFormat = 'markdown' | 'csv' | 'json';

export function ExportModal({ open, findings, onClose }: ExportModalProps) {
  const [format, setFormat] = useState<ExportFormat>('markdown');
  const [copied, setCopied] = useState(false);

  const output = useMemo(() => {
    if (format === 'csv') return exportFindingsToCsv(findings);
    if (format === 'json') return exportFindingsToJson(findings);
    return exportFindingsToMarkdown(findings);
  }, [findings, format]);

  if (!open) return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(output);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleDownload = () => {
    const ext = format === 'markdown' ? 'md' : format;
    const mime =
      format === 'json'
        ? 'application/json;charset=utf-8'
        : format === 'csv'
        ? 'text/csv;charset=utf-8'
        : 'text/markdown;charset=utf-8';
    downloadTextFile(`owasp-lab-sanitized-findings.${ext}`, output, mime);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40"
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-modal-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-3xl bg-white border border-slate-200 rounded-xl shadow-lg max-h-[88vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 id="export-modal-title" className="text-base font-semibold text-slate-900">
              Export Sanitized Findings Report
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              {findings.length} findings · All evidence passed through automatic secret &amp; PII redaction
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close export dialog"
            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg cursor-pointer"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="px-6 py-4 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
            {(
              [
                { id: 'markdown', label: 'Markdown Table' },
                { id: 'csv', label: 'CSV' },
                { id: 'json', label: 'JSON' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => {
                  setFormat(opt.id);
                  setCopied(false);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  format === opt.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Download</span>
            </button>
          </div>
        </div>

        <div className="p-6 overflow-y-auto flex-1 bg-slate-50">
          <pre className="p-4 text-xs font-mono leading-relaxed text-slate-800 bg-white border border-slate-200 rounded-lg overflow-x-auto whitespace-pre-wrap">
            {output}
          </pre>
        </div>
      </div>
    </div>
  );
}
