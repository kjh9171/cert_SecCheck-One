import type { ScanErrorResponse, ScanResponse } from '../types/scan.ts';
import type { EmailHeaderAnalysisResult, ThreatScanResult } from '../types/security.ts';

// Vercel(정적 프론트엔드)과 Cloudflare Worker/Express(백엔드)가 분리 배포된 환경을 지원합니다.
// VITE_API_BASE_URL 미설정 시 현재 오리진(동일 배포)으로 요청합니다.
const rawApiBase = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim() ?? '';
export const API_BASE_URL = rawApiBase.replace(/\/+$/, '');
export const SCAN_ENDPOINT = `${API_BASE_URL}/api/scan`;
export const EMAIL_ANALYZE_ENDPOINT = `${API_BASE_URL}/api/analyze/email-header`;
export const THREAT_SCAN_ENDPOINT = `${API_BASE_URL}/api/analyze/threat`;

export class ScanApiError extends Error {
  readonly status: number | null;
  readonly retryAfterSeconds?: number;

  constructor(message: string, status: number | null, retryAfterSeconds?: number) {
    super(message);
    this.name = 'ScanApiError';
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function isJsonContentType(contentType: string): boolean {
  return contentType.toLowerCase().includes('application/json');
}

function statusHint(status: number): string {
  switch (status) {
    case 400:
      return '요청 형식 또는 점검 대상 URL을 확인해 주세요.';
    case 404:
      return 'API 엔드포인트(/api/scan)를 찾을 수 없습니다. 백엔드 배포 상태 또는 VITE_API_BASE_URL 설정을 확인해 주세요.';
    case 405:
      return '허용되지 않은 요청 방식입니다.';
    case 429:
      return '요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.';
    case 500:
      return '점검 서버에서 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.';
    case 502:
    case 503:
    case 504:
      return '점검 서버가 응답하지 않거나 시간 초과되었습니다. 잠시 후 다시 시도해 주세요.';
    default:
      return '점검 요청을 처리하지 못했습니다.';
  }
}

export async function requestScan(targetUrl: string): Promise<ScanResponse> {
  let response: Response;

  try {
    response = await fetch(SCAN_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: targetUrl, authorized: true }),
    });
  } catch (error) {
    const timedOut =
      error instanceof DOMException && (error.name === 'TimeoutError' || error.name === 'AbortError');
    const where = API_BASE_URL || window.location.origin;
    throw new ScanApiError(
      timedOut
        ? '점검 요청이 시간 초과되었습니다. 잠시 후 다시 시도해 주세요.'
        : `점검 서버에 연결할 수 없습니다 (${where}). 네트워크 연결과 API 배포 상태를 확인해 주세요.`,
      null
    );
  }

  const contentType = response.headers.get('content-type') ?? '';
  const hasJsonBody = isJsonContentType(contentType);
  let payload: unknown = null;

  if (hasJsonBody) {
    payload = await response.json().catch(() => null);
  } else {
    const text = await response.text().catch(() => '');
    payload = text ? { error: text.trim().slice(0, 300) } : null;
  }

  if (!response.ok) {
    const errPayload = (payload ?? {}) as Partial<ScanErrorResponse> & { message?: string };
    const retryHeader = response.headers.get('Retry-After');
    const retryFromHeader = retryHeader ? Number(retryHeader) : NaN;
    const retryAfterSeconds =
      errPayload.retryAfterSeconds ??
      (Number.isFinite(retryFromHeader) ? retryFromHeader : undefined);

    const serverMessage = errPayload.error ?? errPayload.message;
    // 404 + 비JSON(Vercel 정적 404 등)은 서버 본문 대신 원인 힌트를 노출합니다.
    const detail =
      serverMessage && (hasJsonBody || response.status !== 404)
        ? serverMessage
        : statusHint(response.status);

    throw new ScanApiError(
      `[HTTP ${response.status}] ${detail}`,
      response.status,
      retryAfterSeconds
    );
  }

  if (!payload || typeof payload !== 'object' || !Array.isArray((payload as ScanResponse).categories)) {
    throw new ScanApiError(
      `[HTTP ${response.status}] 서버 응답 형식이 올바르지 않습니다.`,
      response.status
    );
  }

  return payload as ScanResponse;
}

/* --------------------- 신규 분석 API 공통 POST 헬퍼 --------------------- */

interface PostAnalysisOptions<T> {
  endpoint: string;
  body: Record<string, string>;
  /** 응답 JSON이 기대한 결과 형식인지 검증 */
  isValidPayload: (payload: unknown) => boolean;
  /** 검증 실패 시 사용할 사용자에게 보이는 오류 문구 */
  invalidPayloadMessage: string;
  /** 요청 실패(네트워크/타임아웃) 시 사용할 오류 문구 */
  networkErrorMessage: string;
}

async function postAnalysis<T>(options: PostAnalysisOptions<T>): Promise<T> {
  let response: Response;

  try {
    response = await fetch(options.endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(options.body),
      signal: AbortSignal.timeout(15_000),
    });
  } catch (error) {
    const timedOut =
      error instanceof DOMException && (error.name === 'TimeoutError' || error.name === 'AbortError');
    throw new ScanApiError(
      timedOut
        ? '요청 시간이 초과되었습니다(15초). 잠시 후 다시 시도해 주세요.'
        : options.networkErrorMessage,
      null
    );
  }

  const contentType = response.headers.get('content-type') ?? '';
  const hasJsonBody = isJsonContentType(contentType);
  let payload: unknown = null;

  if (hasJsonBody) {
    payload = await response.json().catch(() => null);
  } else {
    const text = await response.text().catch(() => '');
    payload = text ? { error: text.trim().slice(0, 300) } : null;
  }

  if (!response.ok) {
    const errPayload = (payload ?? {}) as Partial<ScanErrorResponse> & { message?: string };
    const retryHeader = response.headers.get('Retry-After');
    const retryFromHeader = retryHeader ? Number(retryHeader) : NaN;
    const retryAfterSeconds =
      errPayload.retryAfterSeconds ??
      (Number.isFinite(retryFromHeader) ? retryFromHeader : undefined);

    const serverMessage = errPayload.error ?? errPayload.message;
    const detail = serverMessage && (hasJsonBody || response.status !== 404)
      ? serverMessage
      : statusHint(response.status);

    throw new ScanApiError(
      `[HTTP ${response.status}] ${detail}`,
      response.status,
      retryAfterSeconds
    );
  }

  if (!options.isValidPayload(payload)) {
    throw new ScanApiError(`[HTTP ${response.status}] ${options.invalidPayloadMessage}`, response.status);
  }

  return payload as T;
}

function isEmailAnalysisPayload(payload: unknown): boolean {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    typeof (payload as EmailHeaderAnalysisResult).riskLevel === 'string' &&
    Array.isArray((payload as EmailHeaderAnalysisResult).hops)
  );
}

function isThreatScanPayload(payload: unknown): boolean {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    typeof (payload as ThreatScanResult).found === 'boolean' &&
    typeof (payload as ThreatScanResult).targetType === 'string'
  );
}

/** 메일 원문 헤더 분석 요청 (원문은 메모리 내에서만 처리되고 서버에 저장되지 않음) */
export async function requestEmailHeaderAnalysis(rawHeaders: string): Promise<EmailHeaderAnalysisResult> {
  return postAnalysis<EmailHeaderAnalysisResult>({
    endpoint: EMAIL_ANALYZE_ENDPOINT,
    body: { rawHeaders },
    isValidPayload: isEmailAnalysisPayload,
    invalidPayloadMessage: '서버 응답 형식이 올바르지 않습니다.',
    networkErrorMessage:
      '분석 서버에 연결할 수 없습니다. 네트워크 연결과 API 배포 상태를 확인해 주세요.',
  });
}

/** 악성 여부 검사 요청 (VirusTotal API 키는 서버에만 존재) */
export async function requestThreatScan(input: string): Promise<ThreatScanResult> {
  return postAnalysis<ThreatScanResult>({
    endpoint: THREAT_SCAN_ENDPOINT,
    body: { input },
    isValidPayload: isThreatScanPayload,
    invalidPayloadMessage: '서버 응답 형식이 올바르지 않습니다.',
    networkErrorMessage:
      '검사 서버에 연결할 수 없습니다. 네트워크 연결과 API 배포 상태를 확인해 주세요.',
  });
}
