import type { EngineVerdict, EngineVerdictResult, ThreatStats } from '../types/security.ts';
import type { ThreatTargetType } from '../types/security.ts';

/**
 * VirusTotal API v3 서버 사이드 전용 클라이언트.
 * - API 키는 이 모듈을 호출하는 서버 런타임(process.env.VIRUSTOTAL_API_KEY)에서만 주입받습니다.
 * - 클라이언트 번들에는 절대 노출되지 않습니다 (VITE_ 접두사 env 미사용).
 */

const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const VT_TIMEOUT_MS = 8000;

export class VirusTotalUpstreamError extends Error {
  readonly status: number | null;
  readonly retryAfterSeconds: number | null;

  constructor(message: string, status: number | null, retryAfterSeconds: number | null = null) {
    super(message);
    this.name = 'VirusTotalUpstreamError';
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

interface VtAttributeStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  timeout?: number;
}

interface VtAttributeEngine {
  /** 엔진 원본 판정: malicious/suspicious/harmless/undetected/timeout/confirmed-timeout/failure/type-unsupported */
  category?: string;
  /** 엔진 탐지명 (파일 Report의 경우 탐지 시 문자열, 미탐지 시 null) */
  result?: string | null;
}

interface VtAttributes {
  last_analysis_stats?: VtAttributeStats;
  last_analysis_results?: Record<string, VtAttributeEngine>;
  type_description?: string;
  last_http_response_code?: number;
}

export interface VtReport {
  found: boolean;
  stats: ThreatStats | null;
  engines: EngineVerdict[];
}

/** VirusTotal URL 리소스 ID 규격: base64url(UTF-8 URL), 패딩 제거 */
function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function endpointFor(type: ThreatTargetType, value: string): string {
  switch (type) {
    case 'url':
      return `${VT_BASE_URL}/urls/${toBase64Url(value)}`;
    case 'domain':
      return `${VT_BASE_URL}/domains/${encodeURIComponent(value)}`;
    case 'ip':
      return `${VT_BASE_URL}/ip_addresses/${encodeURIComponent(value)}`;
    case 'hash':
      return `${VT_BASE_URL}/files/${encodeURIComponent(value)}`;
  }
}

/**
 * VirusTotal v3 엔진 판정 매핑.
 * - 원본 판정값은 last_analysis_results[].category 에 있다 (result는 탐지명).
 * - confirmed-timeout은 timeout으로 통합, 그 외 정의되지 않은 값(failure, type-unsupported 등)은 other.
 */
function mapEngineResult(raw: string | undefined): EngineVerdictResult {
  switch (raw) {
    case 'malicious':
      return 'malicious';
    case 'suspicious':
      return 'suspicious';
    case 'harmless':
      return 'harmless';
    case 'undetected':
      return 'undetected';
    case 'timeout':
    case 'confirmed-timeout':
      return 'timeout';
    default:
      return 'other';
  }
}

function buildReport(attributes: VtAttributes | undefined): VtReport {
  const rawStats = attributes?.last_analysis_stats;
  const results = attributes?.last_analysis_results ?? {};

  const engines: EngineVerdict[] = Object.entries(results)
    .map(([engineName, info]) => ({
      engine: engineName,
      result: mapEngineResult(info?.category),
      category: info?.category ?? null,
      detection: info?.result ?? null,
    }))
    .sort((a, b) => {
      const severityRank: Record<EngineVerdictResult, number> = {
        malicious: 0,
        suspicious: 1,
        other: 2,
        timeout: 3,
        undetected: 4,
        harmless: 5,
      };
      const diff = severityRank[a.result] - severityRank[b.result];
      if (diff !== 0) return diff;
      return a.engine.localeCompare(b.engine);
    });

  const malicious = rawStats?.malicious ?? 0;
  const suspicious = rawStats?.suspicious ?? 0;
  const harmless = rawStats?.harmless ?? 0;
  const undetected = rawStats?.undetected ?? 0;
  const timeout = rawStats?.timeout ?? 0;

  const stats: ThreatStats = {
    malicious,
    suspicious,
    harmless,
    undetected,
    total: malicious + suspicious + harmless + undetected + timeout,
  };

  return { found: true, stats, engines };
}

/**
 * VirusTotal에서 평판 리포트를 조회합니다.
 * - 404: 분석 이력 없음(found: false)
 * - 429: VirusTotalUpstreamError(retryAfterSeconds 포함) → RATE_LIMITED 매핑
 * - 401/403/기타: VirusTotalUpstreamError → UPSTREAM_ERROR 매핑 (내부 정보 미노출)
 */
export async function fetchVtReport(
  type: ThreatTargetType,
  value: string,
  apiKey: string
): Promise<VtReport> {
  const response = await fetch(endpointFor(type, value), {
    method: 'GET',
    headers: {
      'x-apikey': apiKey,
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(VT_TIMEOUT_MS),
  });

  if (response.status === 404) {
    return { found: false, stats: null, engines: [] };
  }

  if (response.status === 429) {
    const retryAfter = Number(response.headers.get('Retry-After') ?? '');
    throw new VirusTotalUpstreamError(
      'VirusTotal 요청 한도를 초과했습니다.',
      429,
      Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : 60
    );
  }

  if (response.status === 401 || response.status === 403) {
    throw new VirusTotalUpstreamError('VirusTotal API 인증에 실패했습니다.', response.status);
  }

  if (!response.ok) {
    throw new VirusTotalUpstreamError(
      `VirusTotal API 응답 오류 (HTTP ${response.status}).`,
      response.status
    );
  }

  const payload = (await response.json().catch(() => null)) as
    | { data?: { attributes?: VtAttributes } }
    | null;

  if (!payload || typeof payload !== 'object' || !payload.data) {
    throw new VirusTotalUpstreamError('VirusTotal 응답 형식이 올바르지 않습니다.', response.status);
  }

  return buildReport(payload.data.attributes);
}

/* ------------------------------ 단기 메모리 캐시 (TTL 5분) ------------------------------ */

interface CacheEntry {
  expiresAt: number;
  report: VtReport;
}

const CACHE_TTL_MS = 5 * 60 * 1000;
const CACHE_MAX_ENTRIES = 200;

const reportCache = new Map<string, CacheEntry>();

function cacheKey(type: ThreatTargetType, value: string): string {
  return `${type}:${value}`;
}

function pruneCache(now: number): void {
  if (reportCache.size < CACHE_MAX_ENTRIES) return;
  for (const [key, entry] of reportCache.entries()) {
    if (entry.expiresAt <= now) reportCache.delete(key);
  }
  // 그래도 초과하면 가장 오래된 항목부터 제거
  let overflow = reportCache.size - CACHE_MAX_ENTRIES;
  for (const key of reportCache.keys()) {
    if (overflow <= 0) break;
    reportCache.delete(key);
    overflow -= 1;
  }
}

export function readCachedReport(
  type: ThreatTargetType,
  value: string
): { report: VtReport } | null {
  const entry = reportCache.get(cacheKey(type, value));
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    reportCache.delete(cacheKey(type, value));
    return null;
  }
  return { report: entry.report };
}

export function writeCachedReport(type: ThreatTargetType, value: string, report: VtReport): void {
  const now = Date.now();
  pruneCache(now);
  reportCache.set(cacheKey(type, value), { expiresAt: now + CACHE_TTL_MS, report });
}
