import { checkRateLimit, extractClientIp, type WorkersRateLimitBinding } from '../src/middleware/rateLimit.ts';
import { SsrfBlockedError } from '../src/security/ssrf.ts';
import { runSecurityScan } from '../src/scanners/runScan.ts';
import type { ScanErrorResponse } from '../src/types/scan.ts';

interface AssetsBinding {
  fetch: (request: Request) => Promise<Response>;
}

export interface Env {
  ASSETS: AssetsBinding;
  SCAN_RATE_LIMITER?: WorkersRateLimitBinding;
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
      const rateDecision = await checkRateLimit(clientIp, env.SCAN_RATE_LIMITER);
      if (!rateDecision.allowed) {
        const err: ScanErrorResponse = {
          error: `요청이 너무 많습니다. IP당 1분에 최대 5회 점검 가능합니다. (${rateDecision.retryAfterSeconds}초 후 재시도 가능)`,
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

    const assetResponse = await env.ASSETS.fetch(request);
    const cloned = new Response(assetResponse.body, assetResponse);
    applySecurityHeaders(cloned.headers, false);
    return cloned;
  },
};
