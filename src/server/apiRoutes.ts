import { checkRateLimit, type WorkersRateLimitBinding } from '../middleware/rateLimit.ts';
import {
  MAX_EMAIL_HEADERS_BYTES,
  SsrfBlockedError,
  assertPublicHost,
  emailHeaderRequestSchema,
  threatScanRequestSchema,
  validateEmailHeaderInput,
  validateThreatTarget,
} from '../lib/validators.ts';
import { EmailHeaderParseError, analyzeEmailHeaders } from '../lib/email-header-parser.ts';
import {
  VirusTotalUpstreamError,
  fetchVtReport,
  readCachedReport,
  writeCachedReport,
} from '../lib/virustotal.ts';
import type {
  ApiErrorResponse,
  EmailHeaderAnalysisResult,
  ThreatScanResult,
} from '../types/security.ts';

/**
 * 신규 분석 API 라우트의 공통 핸들러.
 * Express(server.ts), Cloudflare Worker(cloudflare/worker.ts), Vercel Function(api/*)
 * 세 런타임에서 동일하게 재사용됩니다.
 *
 * 개인정보 비저장 원칙: 메일 원문 헤더는 요청 처리 메모리에서만 파싱·분석되고
 * 어떤 DB·로그·캐시에도 저장하지 않습니다 (VT 조회 캐시는 대상 식별자만 보관).
 */

export interface AnalyzeContext {
  clientIp: string;
  /** process.env.VIRUSTOTAL_API_KEY (서버 사이드 전용) */
  vtApiKey?: string;
  scanRateLimiter?: WorkersRateLimitBinding;
  threatRateLimiter?: WorkersRateLimitBinding;
}

export interface AnalyzeResponse {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

/** 웹 점검: IP당 분당 10회 */
export const WEB_SCAN_RATE_LIMIT_PER_MIN = 10;
/** 메일 헤더 분석: IP당 분당 10회 */
export const EMAIL_RATE_LIMIT_PER_MIN = 10;
/** 악성 여부 검사: IP당 분당 4회 (VirusTotal 무료 티어 쿼터 보호) */
export const THREAT_RATE_LIMIT_PER_MIN = 4;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorResponse(
  code: ApiErrorResponse['code'],
  error: string,
  status: number,
  retryAfterSeconds?: number
): AnalyzeResponse {
  const body: ApiErrorResponse = { error, code };
  if (retryAfterSeconds !== undefined) body.retryAfterSeconds = retryAfterSeconds;
  const headers: Record<string, string> = {};
  if (retryAfterSeconds !== undefined) headers['Retry-After'] = String(retryAfterSeconds);
  return { status, body, headers };
}

function parseJsonBody(rawBody: unknown, maxBytes: number): AnalyzeResponse | null {
  if (!isPlainObject(rawBody)) {
    return errorResponse('INVALID_INPUT', '올바른 JSON 요청 형식이 아닙니다.', 400);
  }
  // 헤더/프록시가 본문 크기를 우회하지 못하도록 핸들러 레벨에서도 2차 검증
  const serialized = JSON.stringify(rawBody);
  if (serialized.length > maxBytes) {
    return errorResponse(
      'PAYLOAD_TOO_LARGE',
      `요청 본문이 너무 큽니다. 최대 ${Math.floor(maxBytes / 1024)}KB 이하만 허용됩니다.`,
      413
    );
  }
  return null;
}

/* ------------------------- POST /api/analyze/email-header ------------------------- */

export async function handleEmailHeaderAnalyze(
  rawBody: unknown,
  ctx: AnalyzeContext
): Promise<AnalyzeResponse> {
  const tooLarge = parseJsonBody(rawBody, MAX_EMAIL_HEADERS_BYTES * 2);
  if (tooLarge) return tooLarge;

  const parsed = emailHeaderRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return errorResponse('INVALID_INPUT', '메일 원문 헤더를 입력해 주세요.', 400);
  }

  const validated = validateEmailHeaderInput(parsed.data);
  if (!validated.ok) {
    if (validated.reason === 'PAYLOAD_TOO_LARGE') {
      return errorResponse(
        'PAYLOAD_TOO_LARGE',
        `메일 원문 헤더는 최대 ${Math.floor(MAX_EMAIL_HEADERS_BYTES / 1024)}KB까지 분석할 수 있습니다.`,
        413
      );
    }
    return errorResponse('INVALID_INPUT', '분석할 메일 원문 헤더를 입력해 주세요.', 400);
  }

  const rateDecision = await checkRateLimit(
    ctx.clientIp,
    ctx.scanRateLimiter,
    EMAIL_RATE_LIMIT_PER_MIN,
    'email'
  );
  const headers: Record<string, string> = {
    'X-RateLimit-Limit': String(rateDecision.limit),
    'X-RateLimit-Remaining': String(rateDecision.remaining),
  };
  if (!rateDecision.allowed) {
    return {
      status: 429,
      headers: {
        ...headers,
        'Retry-After': String(rateDecision.retryAfterSeconds),
      },
      body: {
        error: `요청이 너무 많습니다. IP당 1분에 최대 ${EMAIL_RATE_LIMIT_PER_MIN}회 분석 가능합니다. (${rateDecision.retryAfterSeconds}초 후 재시도 가능)`,
        code: 'RATE_LIMITED',
        retryAfterSeconds: rateDecision.retryAfterSeconds,
      } satisfies ApiErrorResponse,
    };
  }

  try {
    // 메모리 내 파싱 후 즉시 반환 — 원문/이메일 주소는 어디에도 저장하지 않음
    const result: EmailHeaderAnalysisResult = analyzeEmailHeaders(validated.rawHeaders);
    return { status: 200, headers, body: result };
  } catch (error) {
    if (error instanceof EmailHeaderParseError) {
      return errorResponse('INVALID_INPUT', error.message, 400);
    }
    return errorResponse(
      'UPSTREAM_ERROR',
      '헤더 분석 중 오류가 발생했습니다. 원문 형식을 확인한 후 다시 시도해 주세요.',
      500
    );
  }
}

/* ----------------------------- POST /api/analyze/threat ----------------------------- */

export async function handleThreatScan(
  rawBody: unknown,
  ctx: AnalyzeContext
): Promise<AnalyzeResponse> {
  const tooLarge = parseJsonBody(rawBody, 16 * 1024);
  if (tooLarge) return tooLarge;

  const parsed = threatScanRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return errorResponse('INVALID_INPUT', '검사 대상을 입력해 주세요.', 400);
  }

  let target;
  try {
    target = validateThreatTarget(parsed.data.input);
  } catch (error) {
    if (error instanceof SsrfBlockedError) {
      return errorResponse(error.errorCode, error.message, 400);
    }
    return errorResponse('INVALID_INPUT', '검사 대상 형식을 확인해 주세요.', 400);
  }

  // SSRF 2단계: 실제 해석 IP 대역 검증 (url/domain)
  try {
    await assertPublicHost(target);
  } catch (error) {
    if (error instanceof SsrfBlockedError) {
      return errorResponse(error.errorCode, error.message, 400);
    }
    return errorResponse('UPSTREAM_ERROR', '대상 호스트 검증 중 오류가 발생했습니다.', 502);
  }

  const rateDecision = await checkRateLimit(
    ctx.clientIp,
    ctx.threatRateLimiter,
    THREAT_RATE_LIMIT_PER_MIN,
    'threat'
  );
  const headers: Record<string, string> = {
    'X-RateLimit-Limit': String(rateDecision.limit),
    'X-RateLimit-Remaining': String(rateDecision.remaining),
  };
  if (!rateDecision.allowed) {
    return {
      status: 429,
      headers: {
        ...headers,
        'Retry-After': String(rateDecision.retryAfterSeconds),
      },
      body: {
        error: `요청이 너무 많습니다. IP당 1분에 최대 ${THREAT_RATE_LIMIT_PER_MIN}회 검사 가능합니다. VirusTotal 무료 쿼터 보호를 위한 제한입니다. (${rateDecision.retryAfterSeconds}초 후 재시도 가능)`,
        code: 'RATE_LIMITED',
        retryAfterSeconds: rateDecision.retryAfterSeconds,
      } satisfies ApiErrorResponse,
    };
  }

  const analyzedAt = new Date().toISOString();

  // API 키 미설정: 데모/안내 폴백 (mode: "mock")
  if (!ctx.vtApiKey) {
    const mockResult: ThreatScanResult = {
      mode: 'mock',
      found: false,
      targetType: target.type,
      target: target.value,
      message:
        'VirusTotal API 키(VIRUSTOTAL_API_KEY)가 서버에 설정되지 않아 데모 모드로 동작합니다. 실제 다중 엔진 평판 조회를 하려면 관리자가 서버 환경 변수에 API 키를 설정해야 합니다.',
      stats: null,
      engines: [],
      cached: false,
      analyzedAt,
    };
    return { status: 200, headers, body: mockResult };
  }

  // 단기 메모리 캐시(TTL 5분) HIT 시 VT 호출 생략 — 쿼터 절약
  const cached = readCachedReport(target.type, target.value);
  if (cached) {
    const result: ThreatScanResult = {
      mode: 'live',
      found: cached.report.found,
      targetType: target.type,
      target: target.value,
      message: cached.report.found
        ? null
        : '미등록 대상입니다. VirusTotal에 아직 분석 이력이 없는 신규 URL/도메인/IP/해시입니다.',
      stats: cached.report.stats,
      engines: cached.report.engines,
      cached: true,
      analyzedAt,
    };
    return { status: 200, headers, body: result };
  }

  try {
    const report = await fetchVtReport(target.type, target.value, ctx.vtApiKey);
    writeCachedReport(target.type, target.value, report);

    const result: ThreatScanResult = {
      mode: 'live',
      found: report.found,
      targetType: target.type,
      target: target.value,
      message: report.found
        ? null
        : '미등록 대상입니다. VirusTotal에 아직 분석 이력이 없는 신규 URL/도메인/IP/해시입니다.',
      stats: report.stats,
      engines: report.engines,
      cached: false,
      analyzedAt,
    };
    return { status: 200, headers, body: result };
  } catch (error) {
    if (error instanceof VirusTotalUpstreamError) {
      if (error.status === 429) {
        return {
          status: 429,
          headers: { ...headers, 'Retry-After': String(error.retryAfterSeconds ?? 60) },
          body: {
            error: `VirusTotal 요청 한도를 초과했습니다. 잠시 후 다시 시도해 주세요. (${error.retryAfterSeconds ?? 60}초 후 재시도 가능)`,
            code: 'RATE_LIMITED',
            retryAfterSeconds: error.retryAfterSeconds ?? 60,
          } satisfies ApiErrorResponse,
        };
      }
      return errorResponse(
        'UPSTREAM_ERROR',
        'VirusTotal API와 통신하지 못했습니다. 잠시 후 다시 시도해 주세요.',
        502
      );
    }
    if (error instanceof DOMException && error.name === 'TimeoutError') {
      return errorResponse(
        'UPSTREAM_ERROR',
        'VirusTotal API 응답이 시간 초과되었습니다(8초). 잠시 후 다시 시도해 주세요.',
        504
      );
    }
    return errorResponse(
      'UPSTREAM_ERROR',
      '악성 여부 검사 중 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.',
      502
    );
  }
}
