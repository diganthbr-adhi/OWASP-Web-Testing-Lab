import { useMemo, useState } from 'react';
import { ArrowUpDown, Plus, Search } from 'lucide-react';
import { Finding, FindingStatus, LabDomain, Severity } from '../types/lab';
import { sanitizeEvidence } from '../utils/sanitizer';
import { SeverityText, StatusText } from './SeverityText';

interface FindingsTableProps {
  findings: Finding[];
  onInspect: (findingId: string) => void;
  onAddNew: () => void;
  onQuickToggleStatus: (findingId: string) => void;
}

type SortKey = 'id' | 'severity' | 'status' | 'domain';

const SEVERITY_RANK: Record<Severity, number> = {
  [Severity.Critical]: 5,
  [Severity.High]: 4,
  [Severity.Medium]: 3,
  [Severity.Low]: 2,
  [Severity.Info]: 1,
};

const DOMAIN_LABELS: Record<LabDomain, string> = {
  [LabDomain.Authentication]: 'Authentication',
  [LabDomain.AccessControl]: 'Access Control',
  [LabDomain.InputHandling]: 'Input Handling',
  [LabDomain.SecurityHeaders]: 'Security Headers',
};

export function FindingsTable({
  findings,
  onInspect,
  onAddNew,
  onQuickToggleStatus,
}: FindingsTableProps) {
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | FindingStatus>('all');
  const [domainFilter, setDomainFilter] = useState<'all' | LabDomain>('all');
  const [sortKey, setSortKey] = useState<SortKey>('severity');
  const [sortDesc, setSortDesc] = useState(true);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDesc((prev) => !prev);
    } else {
      setSortKey(key);
      setSortDesc(key === 'severity');
    }
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings
      .filter((f) => {
        if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
        if (statusFilter !== 'all' && f.status !== statusFilter) return false;
        if (domainFilter !== 'all' && f.domain !== domainFilter) return false;
        if (!q) return true;
        return (
          f.id.toLowerCase().includes(q) ||
          f.title.toLowerCase().includes(q) ||
          f.owaspCategory.toLowerCase().includes(q) ||
          f.cwe.toLowerCase().includes(q) ||
          f.evidenceSummary.toLowerCase().includes(q) ||
          f.rootCause.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        let cmp = 0;
        if (sortKey === 'severity') {
          cmp = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
        } else if (sortKey === 'id') {
          cmp = a.id.localeCompare(b.id, undefined, { numeric: true });
        } else if (sortKey === 'status') {
          cmp = a.status.localeCompare(b.status);
        } else {
          cmp = a.domain.localeCompare(b.domain);
        }
        return sortDesc ? -cmp : cmp;
      });
  }, [findings, query, severityFilter, statusFilter, domainFilter, sortKey, sortDesc]);

  const severityTabs: { label: string; value: 'all' | Severity }[] = [
    { label: 'All', value: 'all' },
    { label: 'Critical', value: Severity.Critical },
    { label: 'High', value: Severity.High },
    { label: 'Medium', value: Severity.Medium },
    { label: 'Low', value: Severity.Low },
  ];

  const resetFilters = () => {
    setQuery('');
    setSeverityFilter('all');
    setStatusFilter('all');
    setDomainFilter('all');
  };

  return (
    <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
      <div className="p-4 sm:p-5 border-b border-slate-200 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Sanitized Findings Table</h2>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              Showing {filtered.length} of {findings.length} documented lab findings · Sensitive tokens, emails, and IPs automatically masked
            </p>
          </div>
          <button
            type="button"
            onClick={onAddNew}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-900 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Add Finding</span>
          </button>
        </div>

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto max-w-full">
            {severityTabs.map((tab) => (
              <button
                key={tab.value}
                type="button"
                onClick={() => setSeverityFilter(tab.value)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  severityFilter === tab.value
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2.5">
            <div className="relative flex-1 sm:flex-initial min-w-[200px]">
              <Search
                className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search ID, title, CWE..."
                aria-label="Search findings"
                className="w-full pl-8 pr-3 py-1.5 text-xs text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
              />
            </div>

            <select
              value={domainFilter}
              onChange={(e) => setDomainFilter(e.target.value as 'all' | LabDomain)}
              aria-label="Filter by domain"
              className="px-2.5 py-1.5 text-xs text-slate-700 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            >
              <option value="all">All Domains</option>
              <option value={LabDomain.Authentication}>Authentication</option>
              <option value={LabDomain.AccessControl}>Access Control</option>
              <option value={LabDomain.InputHandling}>Input Handling</option>
              <option value={LabDomain.SecurityHeaders}>Security Headers</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'all' | FindingStatus)}
              aria-label="Filter by status"
              className="px-2.5 py-1.5 text-xs text-slate-700 bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/30"
            >
              <option value="all">All Statuses</option>
              <option value={FindingStatus.Confirmed}>Confirmed</option>
              <option value={FindingStatus.NeedsReview}>Needs Review</option>
              <option value={FindingStatus.Remediated}>Remediated</option>
            </select>
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="px-6 py-14 text-center space-y-3">
          <p className="text-sm font-medium text-slate-800">No findings match the current filters</p>
          <p className="text-xs text-slate-500">Adjust your search terms or reset filters to view the full sanitized table.</p>
          <div className="flex items-center justify-center gap-3 pt-1">
            <button
              type="button"
              onClick={resetFilters}
              className="px-3.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
            >
              Clear Filters
            </button>
            <button
              type="button"
              onClick={onAddNew}
              className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg cursor-pointer"
            >
              Add Finding
            </button>
          </div>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[920px]">
            <thead className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-600">
              <tr>
                <th className="py-2.5 pl-5 pr-3 w-20">
                  <button
                    type="button"
                    onClick={() => toggleSort('id')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer whitespace-nowrap"
                  >
                    <span>ID</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="py-2.5 px-3">Finding &amp; Root Cause</th>
                <th className="py-2.5 px-3 w-28">
                  <button
                    type="button"
                    onClick={() => toggleSort('severity')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer whitespace-nowrap"
                  >
                    <span>Severity</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="py-2.5 px-3 w-64">Sanitized Evidence</th>
                <th className="py-2.5 px-3 w-32">
                  <button
                    type="button"
                    onClick={() => toggleSort('status')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 cursor-pointer whitespace-nowrap"
                  >
                    <span>Status</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="py-2.5 pl-3 pr-5 w-36 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filtered.map((finding) => {
                const safeEvidence = sanitizeEvidence(finding.evidenceSummary).sanitized;
                return (
                  <tr
                    key={finding.id}
                    onClick={() => onInspect(finding.id)}
                    className="hover:bg-slate-50/90 transition-colors cursor-pointer align-top"
                  >
                    <td className="py-3 pl-5 pr-3 font-mono text-xs font-medium text-slate-600 tabular-nums whitespace-nowrap">
                      {finding.id}
                    </td>
                    <td className="py-3 px-3 max-w-sm">
                      <p className="font-medium text-slate-900 leading-snug">{finding.title}</p>
                      <p className="text-xs text-slate-500 mt-1">
                        {DOMAIN_LABELS[finding.domain]} · {finding.cwe}
                      </p>
                      <p className="text-xs text-slate-600 mt-1 line-clamp-1">{finding.rootCause}</p>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <SeverityText severity={finding.severity} />
                    </td>
                    <td className="py-3 px-3">
                      <p className="text-xs text-slate-700 leading-relaxed line-clamp-2 font-mono">
                        {safeEvidence}
                      </p>
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <StatusText status={finding.status} />
                    </td>
                    <td
                      className="py-3 pl-3 pr-5 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onInspect(finding.id)}
                          className="text-xs font-medium text-blue-700 hover:text-blue-900 hover:underline cursor-pointer"
                        >
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => onQuickToggleStatus(finding.id)}
                          className="text-xs font-medium text-slate-600 hover:text-slate-900 hover:underline cursor-pointer"
                        >
                          {finding.status === FindingStatus.Remediated ? 'Reopen' : 'Verify'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
