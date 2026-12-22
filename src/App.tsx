/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  BookOpen,
  Code2,
  Download,
  FileSpreadsheet,
  KeyRound,
  Lock,
  Menu,
  RotateCcw,
  Shield,
  X,
} from 'lucide-react';
import { ExportModal } from './components/ExportModal';
import { FindingDrawer } from './components/FindingDrawer';
import { FindingsTable } from './components/FindingsTable';
import { LabStageAccessControl } from './components/LabStageAccessControl';
import { LabStageAuth } from './components/LabStageAuth';
import { LabStageHeaders } from './components/LabStageHeaders';
import { LabStageInputHandling } from './components/LabStageInputHandling';
import { MethodologyView } from './components/MethodologyView';
import { NewFindingModal } from './components/NewFindingModal';
import { INITIAL_FINDINGS, LAB_DOMAINS } from './data/findingsData';
import { ActiveView, Finding, FindingStatus, LabDomain, Severity } from './types/lab';

const STORAGE_KEY = 'owasp_web_testing_lab_findings_v1';

function loadInitialFindings(): Finding[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return INITIAL_FINDINGS;
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed as Finding[];
    }
    return INITIAL_FINDINGS;
  } catch {
    return INITIAL_FINDINGS;
  }
}

const DOMAIN_ICONS: Record<LabDomain, typeof KeyRound> = {
  [LabDomain.Authentication]: KeyRound,
  [LabDomain.AccessControl]: Lock,
  [LabDomain.InputHandling]: Code2,
  [LabDomain.SecurityHeaders]: Shield,
};

const VIEW_LABELS: Record<ActiveView, string> = {
  overview: 'Findings Table',
  [LabDomain.Authentication]: '01. Authentication',
  [LabDomain.AccessControl]: '02. Access Control',
  [LabDomain.InputHandling]: '03. Input Handling',
  [LabDomain.SecurityHeaders]: '04. Security Headers',
  methodology: 'Methodology',
};

export default function App() {
  const [findings, setFindings] = useState<Finding[]>(loadInitialFindings);
  const [activeView, setActiveView] = useState<ActiveView>('overview');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [newFindingOpen, setNewFindingOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(findings));
    } catch {
      // Ignore storage quota errors in restricted sandboxes
    }
  }, [findings]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 2600);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedFindingId) ?? null,
    [findings, selectedFindingId]
  );

  const nextFindingId = useMemo(() => {
    const maxNum = findings.reduce((max, item) => {
      const m = /^F-(\d+)$/.exec(item.id);
      return m ? Math.max(max, Number(m[1])) : max;
    }, 0);
    return `F-${String(maxNum + 1).padStart(2, '0')}`;
  }, [findings]);

  const counts = useMemo(() => {
    const critical = findings.filter((f) => f.severity === Severity.Critical).length;
    const high = findings.filter((f) => f.severity === Severity.High).length;
    const open = findings.filter((f) => f.status !== FindingStatus.Remediated).length;
    const remediated = findings.filter((f) => f.status === FindingStatus.Remediated).length;
    return { total: findings.length, critical, high, open, remediated };
  }, [findings]);

  const showNotice = (message: string) => setToast(message);

  const handleCaptureProof = (
    findingId: string,
    summary: string,
    sanitizedTrace: string,
    redactionCount: number,
    outcome: 'Vulnerable' | 'Hardened'
  ) => {
    const timestamp = new Date().toISOString().slice(0, 16).replace('T', ' ');
    const today = timestamp.slice(0, 10);

    setFindings((prev) =>
      prev.map((f) => {
        if (f.id !== findingId) return f;
        const nextStatus =
          outcome === 'Hardened' ? FindingStatus.Remediated : FindingStatus.Confirmed;
        return {
          ...f,
          evidenceSummary: summary,
          minimalProof: sanitizedTrace,
          status: nextStatus,
          lastUpdated: today,
          proofHistory: [
            {
              id: `pf-${Date.now()}`,
              timestamp,
              source: 'Interactive Lab Check',
              summary,
              sanitizedTrace,
              redactionCount,
              outcome,
            },
            ...f.proofHistory,
          ],
        };
      })
    );

    showNotice(`Sanitized proof saved to ${findingId} (${outcome === 'Hardened' ? 'Remediated' : 'Confirmed'}).`);
  };

  const handleUpdateStatus = (findingId: string, status: FindingStatus) => {
    const today = new Date().toISOString().slice(0, 10);
    setFindings((prev) =>
      prev.map((f) => (f.id === findingId ? { ...f, status, lastUpdated: today } : f))
    );
    showNotice(`${findingId} marked as ${status}.`);
  };

  const handleQuickToggleStatus = (findingId: string) => {
    const target = findings.find((f) => f.id === findingId);
    if (!target) return;
    const next =
      target.status === FindingStatus.Remediated
        ? FindingStatus.Confirmed
        : FindingStatus.Remediated;
    handleUpdateStatus(findingId, next);
  };

  const handleUpdateNotes = (findingId: string, notes: string) => {
    setFindings((prev) =>
      prev.map((f) => (f.id === findingId ? { ...f, notes } : f))
    );
  };

  const handleCreateFinding = (newFinding: Finding) => {
    setFindings((prev) => [newFinding, ...prev]);
    setActiveView('overview');
    showNotice(`Added sanitized finding ${newFinding.id}.`);
  };

  const handleDeleteFinding = (findingId: string) => {
    setFindings((prev) => prev.filter((f) => f.id !== findingId));
    showNotice(`Removed ${findingId}.`);
  };

  const handleResetLab = () => {
    if (!confirmReset) {
      setConfirmReset(true);
      window.setTimeout(() => setConfirmReset(false), 3500);
      return;
    }
    setFindings(INITIAL_FINDINGS);
    setConfirmReset(false);
    setSelectedFindingId(null);
    showNotice('Lab findings restored to baseline.');
  };

  const navigate = (view: ActiveView) => {
    setActiveView(view);
    setMobileNavOpen(false);
  };

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 shrink-0">
        <button
          type="button"
          onClick={() => navigate('overview')}
          className="font-display text-sm font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
        >
          OWASP Testing Lab
        </button>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation"
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 rounded-md cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Lab navigation">
        <div className="space-y-1">
          <p className="px-2.5 text-xs font-medium text-slate-500 mb-2">Deliverable</p>
          <button
            type="button"
            onClick={() => navigate('overview')}
            className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm font-medium rounded-lg transition-colors cursor-pointer ${
              activeView === 'overview'
                ? 'bg-slate-200/75 text-slate-900'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <FileSpreadsheet className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="truncate">Findings Table</span>
          </button>
        </div>

        <div className="space-y-1">
          <p className="px-2.5 text-xs font-medium text-slate-500 mb-2">Local Lab Modules</p>
          {LAB_DOMAINS.map((domain) => {
            const Icon = DOMAIN_ICONS[domain.id];
            const domainFindings = findings.filter((f) => f.domain === domain.id);
            const openCount = domainFindings.filter((f) => f.status !== FindingStatus.Remediated).length;
            const active = activeView === domain.id;
            return (
              <button
                key={domain.id}
                type="button"
                onClick={() => navigate(domain.id)}
                className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 text-sm font-medium rounded-lg transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-200/75 text-slate-900'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">
                    {domain.index}. {domain.title}
                  </span>
                </span>
                <span className="text-xs font-mono text-slate-500 tabular-nums shrink-0">
                  {openCount > 0 ? openCount : 'OK'}
                </span>
              </button>
            );
          })}
        </div>

        <div className="space-y-1">
          <p className="px-2.5 text-xs font-medium text-slate-500 mb-2">Reference</p>
          <button
            type="button"
            onClick={() => navigate('methodology')}
            className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm font-medium rounded-lg transition-colors cursor-pointer ${
              activeView === 'methodology'
                ? 'bg-slate-200/75 text-slate-900'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <BookOpen className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="truncate">Methodology</span>
          </button>
        </div>
      </nav>

      <div className="p-3 border-t border-slate-200 shrink-0 space-y-2">
        <button
          type="button"
          onClick={handleResetLab}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{confirmReset ? 'Click again to reset' : 'Reset Local Lab'}</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F5F6F8] text-slate-900">
      <aside className="hidden lg:block w-60 shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden flex bg-slate-900/35"
          onClick={() => setMobileNavOpen(false)}
        >
          <aside
            className="w-64 max-w-[85vw] bg-white h-full border-r border-slate-200"
            onClick={(e) => e.stopPropagation()}
          >
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 text-slate-600 hover:text-slate-900 hover:bg-slate-100 rounded-lg cursor-pointer shrink-0"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap shrink-0">
                OWASP Web Testing Lab
              </span>
              <span className="text-slate-300 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 truncate">
                {VIEW_LABELS[activeView]}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setExportOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export Report</span>
          </button>
        </header>

        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8 space-y-6">
          {activeView === 'overview' && (
            <>
              <section className="space-y-5">
                <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-slate-200 pb-5">
                  <div className="space-y-1.5 max-w-2xl">
                    <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900">
                      Authorized Local Web Security Assessment
                    </h1>
                    <p className="text-sm text-slate-600 leading-relaxed">
                      Test authentication, access control, input handling, and security headers in the sandboxed modules below. Every captured proof is automatically redacted so findings stay safe to share.
                    </p>
                  </div>
                  <p className="text-xs text-slate-500 whitespace-nowrap shrink-0">
                    Local Sandbox · Synthetic Data Only
                  </p>
                </div>

                <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-200 border border-slate-200 rounded-xl overflow-hidden">
                  <div className="bg-white px-5 py-4">
                    <p className="text-xs text-slate-500">Documented Findings</p>
                    <p className="mt-1 text-2xl font-semibold font-mono text-slate-900 tabular-nums">
                      {counts.total}
                    </p>
                  </div>
                  <div className="bg-white px-5 py-4">
                    <p className="text-xs text-slate-500">Critical / High</p>
                    <p className="mt-1 text-2xl font-semibold font-mono text-rose-700 tabular-nums">
                      {counts.critical + counts.high}
                    </p>
                  </div>
                  <div className="bg-white px-5 py-4">
                    <p className="text-xs text-slate-500">Open to Verify</p>
                    <p className="mt-1 text-2xl font-semibold font-mono text-amber-800 tabular-nums">
                      {counts.open}
                    </p>
                  </div>
                  <div className="bg-white px-5 py-4">
                    <p className="text-xs text-slate-500">Remediated</p>
                    <p className="mt-1 text-2xl font-semibold font-mono text-emerald-700 tabular-nums">
                      {counts.remediated}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                  {LAB_DOMAINS.map((domain) => {
                    const domainItems = findings.filter((f) => f.domain === domain.id);
                    const doneItems = domainItems.filter(
                      (f) => f.status === FindingStatus.Remediated
                    ).length;

                    return (
                      <button
                        key={domain.id}
                        type="button"
                        onClick={() => navigate(domain.id)}
                        className="group text-left bg-white border border-slate-200 hover:border-slate-300 rounded-xl p-4 flex flex-col justify-between gap-4 transition-colors cursor-pointer"
                      >
                        <div className="space-y-1.5">
                          <p className="text-xs text-slate-500 tabular-nums">
                            {domain.index} · {domain.owasp}
                          </p>
                          <h2 className="text-sm font-semibold text-slate-900 group-hover:text-blue-700 transition-colors">
                            {domain.title}
                          </h2>
                          <p className="text-xs text-slate-600 leading-relaxed">
                            {domain.shortDesc}
                          </p>
                        </div>

                        <div className="flex items-center justify-between pt-2 border-t border-slate-100 text-xs">
                          <span className="font-mono text-slate-600 tabular-nums">
                            {doneItems}/{domainItems.length} remediated
                          </span>
                          <span className="inline-flex items-center gap-1 font-medium text-blue-700">
                            <span>Open Lab</span>
                            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </section>

              <FindingsTable
                findings={findings}
                onInspect={(id) => setSelectedFindingId(id)}
                onAddNew={() => setNewFindingOpen(true)}
                onQuickToggleStatus={handleQuickToggleStatus}
              />
            </>
          )}

          {activeView === LabDomain.Authentication && (
            <LabStageAuth
              findings={findings}
              onCaptureProof={handleCaptureProof}
              onInspectFinding={(id) => setSelectedFindingId(id)}
            />
          )}

          {activeView === LabDomain.AccessControl && (
            <LabStageAccessControl
              findings={findings}
              onCaptureProof={handleCaptureProof}
              onInspectFinding={(id) => setSelectedFindingId(id)}
            />
          )}

          {activeView === LabDomain.InputHandling && (
            <LabStageInputHandling
              findings={findings}
              onCaptureProof={handleCaptureProof}
              onInspectFinding={(id) => setSelectedFindingId(id)}
            />
          )}

          {activeView === LabDomain.SecurityHeaders && (
            <LabStageHeaders
              findings={findings}
              onCaptureProof={handleCaptureProof}
              onInspectFinding={(id) => setSelectedFindingId(id)}
            />
          )}

          {activeView === 'methodology' && <MethodologyView />}
        </main>
      </div>

      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFindingId(null)}
        onUpdateStatus={handleUpdateStatus}
        onUpdateNotes={handleUpdateNotes}
        onDelete={handleDeleteFinding}
        onOpenLab={(domain) => navigate(domain)}
      />

      <NewFindingModal
        open={newFindingOpen}
        nextId={nextFindingId}
        onClose={() => setNewFindingOpen(false)}
        onCreate={handleCreateFinding}
      />

      <ExportModal
        open={exportOpen}
        findings={findings}
        onClose={() => setExportOpen(false)}
      />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 bg-slate-900 text-white text-xs font-medium px-4 py-2.5 rounded-lg shadow-lg"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
