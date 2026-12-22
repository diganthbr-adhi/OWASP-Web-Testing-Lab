import type { Finding, RedactionResult } from '../types/lab';

interface RedactionRule {
  label: string;
  pattern: RegExp;
  replacement: string;
}

const REDACTION_RULES: RedactionRule[] = [
  {
    label: 'JWT / Bearer Token',
    pattern: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: 'Bearer [REDACTED_TOKEN]',
  },
  {
    label: 'JWT Compact String',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,
    replacement: '[REDACTED_JWT]',
  },
  {
    label: 'Session Cookie Value',
    pattern: /\b(session_id|sid|session|connect\.sid|JSESSIONID|PHPSESSID)=([^;\s]+)/gi,
    replacement: '$1=[REDACTED_SESSION]',
  },
  {
    label: 'Secret / API Key',
    pattern: /\b(api[_-]?key|secret|token|password|passwd|pwd)(["']?\s*[:=]\s*["']?)([^"'\s,;}{]+)/gi,
    replacement: '$1$2[REDACTED]',
  },
  {
    label: 'Email Address',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: '[REDACTED_EMAIL]',
  },
  {
    label: 'IPv4 Address',
    pattern: /\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b/g,
    replacement: '[REDACTED_IP]',
  },
];

export function sanitizeEvidence(input: string): RedactionResult {
  let sanitized = input;
  const counts: { label: string; count: number }[] = [];
  let total = 0;

  for (const rule of REDACTION_RULES) {
    const matches = sanitized.match(rule.pattern);
    if (matches && matches.length > 0) {
      counts.push({ label: rule.label, count: matches.length });
      total += matches.length;
      sanitized = sanitized.replace(rule.pattern, rule.replacement);
    }
  }

  return { sanitized, counts, total };
}

export function escapeHtmlEntities(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

export function describeSpecialCharacters(raw: string): {
  char: string;
  escaped: string;
  reason: string;
  count: number;
}[] {
  const defs = [
    { char: '<', escaped: '&lt;', reason: 'Starts HTML tag' },
    { char: '>', escaped: '&gt;', reason: 'Closes HTML tag' },
    { char: '"', escaped: '&quot;', reason: 'Breaks double-quoted attribute' },
    { char: "'", escaped: '&#x27;', reason: 'Breaks single-quoted string/attribute' },
    { char: '&', escaped: '&amp;', reason: 'Starts HTML entity reference' },
    { char: ';', escaped: '(literal)', reason: 'Terminates statements in SQL/shell contexts' },
  ];

  return defs
    .map((def) => ({
      ...def,
      count: raw.split(def.char).length - 1,
    }))
    .filter((entry) => entry.count > 0);
}

function escapeMarkdownCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

export function exportFindingsToMarkdown(findings: Finding[]): string {
  const header = [
    '# OWASP Web Testing Lab — Sanitized Findings Report',
    '',
    `Generated: ${new Date().toISOString().slice(0, 10)} | Total Findings: ${findings.length}`,
    'Scope: Authorized local training environment (sensitive tokens, emails, and network addresses redacted).',
    '',
    '| ID | Title | OWASP Category | Severity | Status | Sanitized Evidence | Root Cause | Business Impact | Remediation |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ];

  const rows = findings.map((f) => {
    const cleanEvidence = sanitizeEvidence(f.evidenceSummary).sanitized;
    return `| ${escapeMarkdownCell(f.id)} | ${escapeMarkdownCell(f.title)} | ${escapeMarkdownCell(f.owaspCategory)} | ${f.severity} | ${f.status} | ${escapeMarkdownCell(cleanEvidence)} | ${escapeMarkdownCell(f.rootCause)} | ${escapeMarkdownCell(f.businessImpact)} | ${escapeMarkdownCell(f.remediation)} |`;
  });

  const detailSections = findings.flatMap((f) => [
    '',
    `## ${f.id}: ${f.title}`,
    `- **OWASP / CWE**: ${f.owaspCategory} · ${f.cwe}`,
    `- **Severity / Status**: ${f.severity} · ${f.status}`,
    `- **Component**: \`${f.affectedComponent}\``,
    `- **Root Cause**: ${f.rootCause}`,
    `- **Business Impact**: ${f.businessImpact}`,
    `- **Remediation**: ${f.remediation}`,
    '',
    '**Sanitized Minimal Proof**',
    '```text',
    sanitizeEvidence(f.minimalProof).sanitized,
    '```',
  ]);

  return [...header, ...rows, ...detailSections].join('\n');
}

function escapeCsvCell(value: string): string {
  const cleaned = value.replace(/\r?\n/g, ' ').trim();
  const neutralized = /^[=+\-@]/.test(cleaned) ? `'${cleaned}` : cleaned;
  if (/[",]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function exportFindingsToCsv(findings: Finding[]): string {
  const columns = [
    'ID',
    'Title',
    'OWASP Category',
    'CWE',
    'Severity',
    'Status',
    'Affected Component',
    'Sanitized Evidence',
    'Root Cause',
    'Business Impact',
    'Remediation',
    'Last Updated',
  ];

  const lines = [columns.join(',')];
  for (const f of findings) {
    lines.push(
      [
        f.id,
        f.title,
        f.owaspCategory,
        f.cwe,
        f.severity,
        f.status,
        f.affectedComponent,
        sanitizeEvidence(f.evidenceSummary).sanitized,
        f.rootCause,
        f.businessImpact,
        f.remediation,
        f.lastUpdated,
      ]
        .map(escapeCsvCell)
        .join(',')
    );
  }
  return lines.join('\n');
}

export function exportFindingsToJson(findings: Finding[]): string {
  const payload = {
    reportTitle: 'OWASP Web Testing Lab — Sanitized Findings Report',
    generatedAt: new Date().toISOString(),
    scope: 'Authorized local training environment (redacted deliverable)',
    totalFindings: findings.length,
    findings: findings.map((f) => ({
      id: f.id,
      title: f.title,
      domain: f.domain,
      owaspCategory: f.owaspCategory,
      cwe: f.cwe,
      severity: f.severity,
      status: f.status,
      affectedComponent: f.affectedComponent,
      evidenceSummary: sanitizeEvidence(f.evidenceSummary).sanitized,
      minimalProof: sanitizeEvidence(f.minimalProof).sanitized,
      rootCause: f.rootCause,
      businessImpact: f.businessImpact,
      remediation: f.remediation,
      verificationSteps: f.verificationSteps,
      lastUpdated: f.lastUpdated,
    })),
  };

  return JSON.stringify(payload, null, 2);
}

export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
