import { checkRateLimit, extractClientIp, type WorkersRateLimitBinding } from '../src/middleware/rateLimit.ts';
import { SsrfBlockedError } from '../src/security/ssrf.ts';
import { runSecurityScan } from '../src/scanners/runScan.ts';
import {
  handleEmailHeaderAnalyze,
  handleThreatScan,
  WEB_SCAN_RATE_LIMIT_PER_MIN,
  type AnalyzeContext,
} from '../src/server/apiRoutes.ts';
import type { ScanErrorResponse } from '../src/types/scan.ts';

interface AssetsBinding {
  fetch: (request: Request) => Promise<Response>;
}

export interface Env {
  ASSETS: AssetsBinding;
  SCAN_RATE_LIMITER?: WorkersRateLimitBinding;
  THREAT_RATE_LIMITER?: WorkersRateLimitBinding;
  /** VirusTotal API v3 키 — 서버 사이드 전용 바인딩/환경 변수 */
  VIRUSTOTAL_API_KEY?: string;
}

function applySecurityHeaders(headers: Headers, isApi: boolean): void {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (isApi) {
    headers.set('Cache-Control', 'no-store');
  } else {
    headers.set(
      'Content-Security-Policy',
      "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; img-src 'self' data: blob:; script-src 'self';"
    );
  }
}

function applyCors(headers: Headers): void {
  headers.set('Access-Control-Allow-Origin', '*');
  headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
  headers.set('Access-Control-Allow-Headers', 'Content-Type');
  headers.set('Access-Control-Max-Age', '86400');
}

function jsonResponse(payload: unknown, status: number, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    ...(extraHeaders ?? {}),
  });
  applyCors(headers);
  applySecurityHeaders(headers, true);
  return new Response(JSON.stringify(payload), { status, headers });
}

class BodyTooLargeError extends Error {}

/**
 * 요청 본문을 maxBytes 이내로 스트리밍 읽어 JSON으로 파싱합니다.
 * 한도 초과 시 BodyTooLargeError를 던져 메모리 고갈을 방지합니다.
 */
async function readJsonBodyCapped(request: Request, maxBytes: number): Promise<unknown> {
  if (!request.body) return {};

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          throw new BodyTooLargeError();
        }
        chunks.push(value);
      }
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      // 스트림 종료 오류는 무시
    }
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder('utf-8', { fatal: false }).decode(merged);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/api/scan') {
      if (request.method === 'OPTIONS') {
        const headers = new Headers();
        applyCors(headers);
        applySecurityHeaders(headers, true);
        return new Response(null, { status: 204, headers });
      }

      if (request.method !== 'POST') {
        return jsonResponse({ error: '허용되지 않은 HTTP 메서드입니다.', code: 'INVALID_INPUT' }, 405);
      }

      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: '올바른 JSON 요청 형식이 아닙니다.', code: 'INVALID_INPUT' }, 400);
      }

      if (!body || body.authorized !== true) {
        const err: ScanErrorResponse = {
          error: '웹사이트 점검 권한 확인에 동의해 주세요.',
          code: 'UNAUTHORIZED_CHECK',
        };
        return jsonResponse(err, 400);
      }

      if (typeof body.url !== 'string' || !body.url.trim()) {
        const err: ScanErrorResponse = {
          error: '유효한 공개 웹사이트 URL을 입력해 주세요.',
          code: 'INVALID_INPUT',
        };
        return jsonResponse(err, 400);
      }

      const clientIp = extractClientIp(request.headers);
      const rateDecision = await checkRateLimit(
        clientIp,
        env.SCAN_RATE_LIMITER,
        WEB_SCAN_RATE_LIMIT_PER_MIN,
        'scan'
      );
      if (!rateDecision.allowed) {
        const err: ScanErrorResponse = {
          error: `요청이 너무 많습니다. IP당 1분에 최대 ${WEB_SCAN_RATE_LIMIT_PER_MIN}회 점검 가능합니다. (${rateDecision.retryAfterSeconds}초 후 재시도 가능)`,
          code: 'RATE_LIMITED',
          retryAfterSeconds: rateDecision.retryAfterSeconds,
        };
        return jsonResponse(err, 429, { 'Retry-After': String(rateDecision.retryAfterSeconds) });
      }

      try {
        const result = await runSecurityScan(body.url);
        return jsonResponse(result, 200);
      } catch (error) {
        if (error instanceof SsrfBlockedError) {
          const err: ScanErrorResponse = {
            error: error.message,
            code: error.errorCode,
          };
          return jsonResponse(err, 400);
        }

        const err: ScanErrorResponse = {
          error: '웹사이트 점검 중 일시적인 오류가 발생했습니다.',
          code: 'SCAN_FAILED',
        };
        return jsonResponse(err, 500);
      }
    }

    if (url.pathname === '/api/analyze/email-header' || url.pathname === '/api/analyze/threat') {
      if (request.method === 'OPTIONS') {
        const headers = new Headers();
        applyCors(headers);
        applySecurityHeaders(headers, true);
        return new Response(null, { status: 204, headers });
      }

      if (request.method !== 'POST') {
        return jsonResponse({ error: '허용되지 않은 HTTP 메서드입니다.', code: 'INVALID_INPUT' }, 405);
      }

      const isEmailRoute = url.pathname === '/api/analyze/email-header';
      const maxBodyBytes = isEmailRoute ? 300 * 1024 : 16 * 1024;

      let body: unknown;
      try {
        body = await readJsonBodyCapped(request, maxBodyBytes);
      } catch (error) {
        if (error instanceof BodyTooLargeError) {
          return jsonResponse(
            {
              error: '요청 본문이 너무 큽니다.',
              code: 'PAYLOAD_TOO_LARGE',
            },
            413
          );
        }
        return jsonResponse({ error: '올바른 JSON 요청 형식이 아닙니다.', code: 'INVALID_INPUT' }, 400);
      }

      const analyzeCtx: AnalyzeContext = {
        clientIp: extractClientIp(request.headers),
        vtApiKey: env.VIRUSTOTAL_API_KEY,
        scanRateLimiter: env.SCAN_RATE_LIMITER,
        threatRateLimiter: env.THREAT_RATE_LIMITER,
      };

      const result = isEmailRoute
        ? await handleEmailHeaderAnalyze(body, analyzeCtx)
        : await handleThreatScan(body, analyzeCtx);

      return jsonResponse(result.body, result.status, result.headers);
    }

    const assetResponse = await env.ASSETS.fetch(request);
    const cloned = new Response(assetResponse.body, assetResponse);
    applySecurityHeaders(cloned.headers, false);
    return cloned;
  },
};
