import type { IncomingMessage, ServerResponse } from 'node:http';
import worker, { type Env } from '../cloudflare/worker.ts';

const MAX_BODY_BYTES = 16 * 1024;

class PayloadTooLargeError extends Error {}

async function readRequestBody(req: IncomingMessage): Promise<string | undefined> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) {
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }

  if (total === 0) return undefined;
  return Buffer.concat(chunks).toString('utf8');
}

function toWebRequest(req: IncomingMessage, body: string | undefined): Request {
  const host = req.headers.host ?? 'localhost';
  const forwardedProto = req.headers['x-forwarded-proto'];
  const proto =
    (Array.isArray(forwardedProto) ? forwardedProto[0] : forwardedProto)?.split(',')[0]?.trim() ||
    'https';
  const url = new URL(req.url ?? '/', `${proto}://${host}`);

  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    // 본문을 문자열로 재구성하므로 길이/연결 관련 헤더는 제외합니다.
    if (key === 'content-length' || key === 'connection' || key === 'transfer-encoding') continue;
    if (Array.isArray(value)) {
      for (const v of value) headers.append(key, v);
    } else {
      headers.set(key, value);
    }
  }

  const method = req.method ?? 'GET';
  const hasBody = method !== 'GET' && method !== 'HEAD' && body !== undefined;
  return new Request(url, { method, headers, body: hasBody ? body : undefined });
}

export default async function handler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let request: Request;

  try {
    const body = await readRequestBody(req);
    request = toWebRequest(req, body);
  } catch (error) {
    const isTooLarge = error instanceof PayloadTooLargeError;
    res.statusCode = isTooLarge ? 413 : 400;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.end(
      JSON.stringify({
        error: isTooLarge ? '요청 본문이 너무 큽니다.' : '요청을 해석할 수 없습니다.',
        code: 'INVALID_INPUT',
      })
    );
    return;
  }

  const env = {
    // /api/scan 경로만 이 함수로 라우팅되므로 ASSETS 폴백은 사용되지 않습니다.
    ASSETS: {
      fetch: async () => new Response('Not Found', { status: 404 }),
    },
  } as Env;

  const response = await worker.fetch(request, env);

  res.statusCode = response.status;
  response.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });

  const bodyBuffer = Buffer.from(await response.arrayBuffer());
  res.end(bodyBuffer);
}
