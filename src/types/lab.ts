export enum Severity {
  Critical = 'Critical',
  High = 'High',
  Medium = 'Medium',
  Low = 'Low',
  Info = 'Informational',
}

export enum FindingStatus {
  Confirmed = 'Confirmed',
  NeedsReview = 'Needs Review',
  Remediated = 'Remediated',
}

export enum LabDomain {
  Authentication = 'authentication',
  AccessControl = 'access-control',
  InputHandling = 'input-handling',
  SecurityHeaders = 'security-headers',
}

export type ActiveView =
  | 'overview'
  | LabDomain.Authentication
  | LabDomain.AccessControl
  | LabDomain.InputHandling
  | LabDomain.SecurityHeaders
  | 'methodology';

export interface ProofEntry {
  id: string;
  timestamp: string;
  source: 'Seeded Lab Baseline' | 'Interactive Lab Check' | 'Manual Note';
  summary: string;
  sanitizedTrace: string;
  redactionCount: number;
  outcome: 'Vulnerable' | 'Hardened' | 'Observation';
}

export interface CodeExample {
  label: string;
  language: string;
  vulnerable: string;
  remediated: string;
}

export interface Finding {
  id: string;
  title: string;
  domain: LabDomain;
  owaspCategory: string;
  cwe: string;
  severity: Severity;
  status: FindingStatus;
  affectedComponent: string;
  evidenceSummary: string;
  minimalProof: string;
  rootCause: string;
  businessImpact: string;
  remediation: string;
  verificationSteps: string[];
  codeExample: CodeExample;
  proofHistory: ProofEntry[];
  notes: string;
  isCustom?: boolean;
  lastUpdated: string;
}

export interface LabDomainMeta {
  id: LabDomain;
  index: string;
  title: string;
  owasp: string;
  shortDesc: string;
  objective: string;
}

export interface RedactionResult {
  sanitized: string;
  counts: {
    label: string;
    count: number;
  }[];
  total: number;
}
