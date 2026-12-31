import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { checkRateLimit, extractClientIp } from './src/middleware/rateLimit.ts';
import { SsrfBlockedError } from './src/security/ssrf.ts';
import { runSecurityScan } from './src/scanners/runScan.ts';
import {
  EMAIL_RATE_LIMIT_PER_MIN,
  THREAT_RATE_LIMIT_PER_MIN,
  WEB_SCAN_RATE_LIMIT_PER_MIN,
  handleEmailHeaderAnalyze,
  handleThreatScan,
} from './src/server/apiRoutes.ts';
import type { ScanErrorResponse } from './src/types/scan.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', true);
  // 전역 파서 한도는 여유 있게 잡고, 실제 라우트별 크기 검증은 핸들러에서 수행합니다.
  app.use(express.json({ limit: '300kb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // CORS for the scan API (Vercel frontend -> Worker/Express backend)
  app.use('/api', (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.post('/api/scan', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Frame-Options', 'DENY');

    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== 'object') {
      const err: ScanErrorResponse = {
        error: '올바른 JSON 요청 형식이 아닙니다.',
        code: 'INVALID_INPUT',
      };
      return res.status(400).json(err);
    }

    if (body.authorized !== true) {
      const err: ScanErrorResponse = {
        error: '웹사이트 점검 권한 확인에 동의해 주세요.',
        code: 'UNAUTHORIZED_CHECK',
      };
      return res.status(400).json(err);
    }

    if (typeof body.url !== 'string' || !body.url.trim()) {
      const err: ScanErrorResponse = {
        error: '유효한 공개 웹사이트 URL을 입력해 주세요.',
        code: 'INVALID_INPUT',
      };
      return res.status(400).json(err);
    }

    const clientIp =
      extractClientIp({
        get: (name) => req.header(name),
      }) ||
      req.ip ||
      '127.0.0.1';

    const rateDecision = await checkRateLimit(
      clientIp,
      undefined,
      WEB_SCAN_RATE_LIMIT_PER_MIN,
      'scan'
    );
    res.setHeader('X-RateLimit-Limit', String(rateDecision.limit));
    res.setHeader('X-RateLimit-Remaining', String(rateDecision.remaining));

    if (!rateDecision.allowed) {
      res.setHeader('Retry-After', String(rateDecision.retryAfterSeconds));
      const err: ScanErrorResponse = {
        error: `요청이 너무 많습니다. IP당 1분에 최대 ${WEB_SCAN_RATE_LIMIT_PER_MIN}회 점검 가능합니다. (${rateDecision.retryAfterSeconds}초 후 재시도 가능)`,
        code: 'RATE_LIMITED',
        retryAfterSeconds: rateDecision.retryAfterSeconds,
      };
      return res.status(429).json(err);
    }

    try {
      const result = await runSecurityScan(body.url);
      return res.status(200).json(result);
    } catch (error) {
      if (error instanceof SsrfBlockedError) {
        const err: ScanErrorResponse = {
          error: error.message,
          code: error.errorCode,
        };
        return res.status(400).json(err);
      }

      const err: ScanErrorResponse = {
        error: '웹사이트 점검 중 일시적인 오류가 발생했습니다. 대상 주소를 확인한 후 다시 시도해 주세요.',
        code: 'SCAN_FAILED',
      };
      return res.status(500).json(err);
    }
  });

  // 메일 원문 헤더 분석 (신규): 외부 네트워크 호출 없이 메모리 내 파싱
  app.post('/api/analyze/email-header', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const clientIp =
      extractClientIp({
        get: (name) => req.header(name),
      }) ||
      req.ip ||
      '127.0.0.1';

    const result = await handleEmailHeaderAnalyze(req.body, { clientIp });
    return res.status(result.status).json(result.body);
  });

  // 악성 여부 검사 (신규): VirusTotal API v3 서버 사이드 호출
  app.post('/api/analyze/threat', async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const clientIp =
      extractClientIp({
        get: (name) => req.header(name),
      }) ||
      req.ip ||
      '127.0.0.1';

    const result = await handleThreatScan(req.body, {
      clientIp,
      vtApiKey: process.env.VIRUSTOTAL_API_KEY,
    });
    return res.status(result.status).json(result.body);
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  return app;
}

const port = Number(process.env.PORT) || 3000;
createApp()
  .then((app) => {
    app.listen(port, '0.0.0.0', () => {
      console.log(`SecCheck One server listening on http://0.0.0.0:${port}`);
    });
  })
  .catch((err) => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
