export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info' | 'error';

export type CategoryId =
  | 'transport'
  | 'certificate'
  | 'headers'
  | 'cookies'
  | 'dns'
  | 'publicFiles';

export interface RemediationSnippet {
  label: string;
  code: string;
}

export interface CheckItem {
  id: string;
  name: string;
  status: CheckStatus;
  currentValue: string | null;
  summary: string;
  remediation: string;
  codeSnippet?: string;
  snippets?: RemediationSnippet[];
}

export interface CategoryResult {
  id: CategoryId;
  name: string;
  description: string;
  items: CheckItem[];
}

export interface ScanMeta {
  targetUrl: string;
  finalUrl: string;
  hostname: string;
  checkedAt: string;
  durationMs: number;
}

export interface ScanSummary {
  score: number;
  passCount: number;
  warnCount: number;
  failCount: number;
  infoCount: number;
  errorCount: number;
}

export interface ScanResponse {
  meta: ScanMeta;
  summary: ScanSummary;
  categories: CategoryResult[];
}

export interface ScanRequest {
  url: string;
  authorized: boolean;
}

export interface ScanErrorResponse {
  error: string;
  code: 'INVALID_INPUT' | 'UNAUTHORIZED_CHECK' | 'SSRF_BLOCKED' | 'RATE_LIMITED' | 'TIMEOUT' | 'SCAN_FAILED';
  retryAfterSeconds?: number;
}
