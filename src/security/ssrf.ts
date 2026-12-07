export interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

export interface DohResponse {
  Status: number;
  Answer?: DohAnswer[];
}

export class SsrfBlockedError extends Error {
  public readonly statusCode: number;
  public readonly errorCode: 'INVALID_INPUT' | 'SSRF_BLOCKED';

  constructor(message: string, errorCode: 'INVALID_INPUT' | 'SSRF_BLOCKED' = 'SSRF_BLOCKED') {
    super(message);
    this.name = 'SsrfBlockedError';
    this.statusCode = 400;
    this.errorCode = errorCode;
  }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
]);

const BLOCKED_HOSTNAME_SUFFIXES = ['.local', '.internal', '.localhost', '.arpa', '.localdomain'];

const IPV4_CIDR_BLOCKLIST: Array<{ network: number; mask: number }> = [
  parseIpv4Cidr('0.0.0.0/8'),
  parseIpv4Cidr('10.0.0.0/8'),
  parseIpv4Cidr('100.64.0.0/10'),
  parseIpv4Cidr('127.0.0.0/8'),
  parseIpv4Cidr('169.254.0.0/16'),
  parseIpv4Cidr('172.16.0.0/12'),
  parseIpv4Cidr('192.0.0.0/24'),
  parseIpv4Cidr('192.0.2.0/24'),
  parseIpv4Cidr('192.168.0.0/16'),
  parseIpv4Cidr('198.18.0.0/15'),
  parseIpv4Cidr('198.51.100.0/24'),
  parseIpv4Cidr('203.0.113.0/24'),
  parseIpv4Cidr('224.0.0.0/4'),
  parseIpv4Cidr('240.0.0.0/4'),
];

function parseIpv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    value = (value << 8) | num;
  }
  return value >>> 0;
}

function parseIpv4Cidr(cidr: string): { network: number; mask: number } {
  const [ip, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  const ipInt = parseIpv4ToInt(ip);
  if (ipInt === null || Number.isNaN(prefix)) {
    throw new Error(`Invalid CIDR: ${cidr}`);
  }
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return { network: (ipInt & mask) >>> 0, mask };
}

function isBlockedIpv4(ip: string): boolean {
  const ipInt = parseIpv4ToInt(ip);
  if (ipInt === null) return false;
  return IPV4_CIDR_BLOCKLIST.some(({ network, mask }) => (ipInt & mask) >>> 0 === network);
}

function expandIpv6(rawIp: string): number[] | null {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!ip.includes(':')) return null;

  let working = ip;
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4Int = parseIpv4ToInt(tail);
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const groups = side.split(':');
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(halves[0]);
  const right = parseSide(halves[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv6(rawIp: string): boolean {
  const groups = expandIpv6(rawIp);
  if (!groups) return false;

  const isUnspecified = groups.every((g) => g === 0);
  const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  if (isUnspecified || isLoopback) return true;

  // Unique Local IPv6 (fc00::/7)
  if ((groups[0] & 0xfe00) === 0xfc00) return true;

  // Link-Local (fe80::/10)
  if ((groups[0] & 0xffc0) === 0xfe80) return true;

  // Multicast (ff00::/8)
  if ((groups[0] & 0xff00) === 0xff00) return true;

  // IPv4-mapped IPv6 (::ffff:0:0/96)
  const isV4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (isV4Mapped) {
    const mappedIp = [
      (groups[6] >>> 8) & 0xff,
      groups[6] & 0xff,
      (groups[7] >>> 8) & 0xff,
      groups[7] & 0xff,
    ].join('.');
    return isBlockedIpv4(mappedIp);
  }

  // 6to4 (2002::/16) embedding private v4
  if (groups[0] === 0x2002) {
    const embeddedIp = [
      (groups[1] >>> 8) & 0xff,
      groups[1] & 0xff,
      (groups[2] >>> 8) & 0xff,
      groups[2] & 0xff,
    ].join('.');
    if (isBlockedIpv4(embeddedIp)) return true;
  }

  return false;
}

export function isIpLiteral(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  return parseIpv4ToInt(clean) !== null || expandIpv6(clean) !== null;
}

export function isBlockedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '');
  if (parseIpv4ToInt(clean) !== null) {
    return isBlockedIpv4(clean);
  }
  if (expandIpv6(clean) !== null) {
    return isBlockedIpv6(clean);
  }
  return false;
}

export function normalizeAndValidateUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new SsrfBlockedError('유효한 공개 웹사이트 URL을 입력해 주세요.', 'INVALID_INPUT');
  }

  // Reject control characters, whitespace, or backslashes
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || /\s/.test(trimmed[i]) || trimmed[i] === '\\') {
      throw new SsrfBlockedError('URL에 허용되지 않는 문자가 포함되어 있습니다.', 'INVALID_INPUT');
    }
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new SsrfBlockedError('올바른 형식의 웹사이트 URL을 입력해 주세요.', 'INVALID_INPUT');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfBlockedError('http:// 또는 https:// 주소만 점검할 수 있습니다.', 'INVALID_INPUT');
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('사용자 인증 정보(username:password@)가 포함된 URL은 허용되지 않습니다.', 'INVALID_INPUT');
  }

  // Only allow standard HTTP/HTTPS default ports (80, 443, or omitted) to prevent port scanning
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    throw new SsrfBlockedError('비표준 포트가 지정된 URL은 점검할 수 없습니다.', 'INVALID_INPUT');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!host) {
    throw new SsrfBlockedError('유효한 도메인 또는 호스트명이 필요합니다.', 'INVALID_INPUT');
  }

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => host.endsWith(suffix))
  ) {
    throw new SsrfBlockedError('내부망 또는 로컬 호스트 주소는 점검할 수 없습니다.', 'SSRF_BLOCKED');
  }

  // Reject non-dotted single-label hostnames (e.g. http://intranet)
  if (!isIpLiteral(host) && !host.includes('.')) {
    throw new SsrfBlockedError('내부 호스트명 또는 단일 라벨 주소는 점검할 수 없습니다.', 'SSRF_BLOCKED');
  }

  if (isIpLiteral(host)) {
    if (isBlockedIp(host)) {
      throw new SsrfBlockedError('내부망 또는 예약된 IP 주소는 점검할 수 없습니다.', 'SSRF_BLOCKED');
    }
    // Also reject raw IPv4/IPv6 with non-routable decimal/octal formats caught by URL
    const clean = host.replace(/^\[|\]$/g, '');
    if (isBlockedIp(clean)) {
      throw new SsrfBlockedError('내부망 또는 예약된 IP 주소는 점검할 수 없습니다.', 'SSRF_BLOCKED');
    }
  }

  return parsed;
}

async function queryDohIpRecords(
  hostname: string,
  type: 'A' | 'AAAA',
  signal: AbortSignal
): Promise<string[]> {
  const endpoint = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${type}`;
  const res = await fetch(endpoint, {
    headers: { Accept: 'application/dns-json' },
    signal,
  });
  if (!res.ok) return [];
  const data = (await res.json()) as DohResponse;
  if (!data.Answer) return [];
  const expectedType = type === 'A' ? 1 : 28;
  return data.Answer.filter((a) => a.type === expectedType).map((a) => a.data.trim());
}

export async function assertHostnameNotPrivate(
  hostname: string,
  parentSignal?: AbortSignal
): Promise<void> {
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => host.endsWith(suffix))
  ) {
    throw new SsrfBlockedError('내부망 또는 로컬 호스트 주소는 점검할 수 없습니다.', 'SSRF_BLOCKED');
  }

  if (isIpLiteral(host)) {
    if (isBlockedIp(host)) {
      throw new SsrfBlockedError('내부망 또는 예약된 IP 주소는 점검할 수 없습니다.', 'SSRF_BLOCKED');
    }
    return;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  const onParentAbort = () => controller.abort();
  parentSignal?.addEventListener('abort', onParentAbort, { once: true });

  try {
    const [v4Res, v6Res] = await Promise.allSettled([
      queryDohIpRecords(host, 'A', controller.signal),
      queryDohIpRecords(host, 'AAAA', controller.signal),
    ]);

    const resolvedIps: string[] = [];
    if (v4Res.status === 'fulfilled') resolvedIps.push(...v4Res.value);
    if (v6Res.status === 'fulfilled') resolvedIps.push(...v6Res.value);

    for (const ip of resolvedIps) {
      if (isBlockedIp(ip)) {
        throw new SsrfBlockedError(
          '내부망 또는 예약된 IP 주소로 연결되는 도메인은 점검할 수 없습니다.',
          'SSRF_BLOCKED'
        );
      }
    }
  } finally {
    clearTimeout(timer);
    parentSignal?.removeEventListener('abort', onParentAbort);
  }
}

export interface SafeFetchResult {
  response: Response;
  finalUrl: string;
  redirectChain: Array<{ from: string; to: string; status: number }>;
}

export async function safeFetchWithRedirects(
  initialUrl: string,
  options: {
    method?: 'GET' | 'HEAD';
    timeoutMs: number;
    maxRedirects?: number;
    parentSignal?: AbortSignal;
    headers?: Record<string, string>;
  }
): Promise<SafeFetchResult> {
  const maxRedirects = options.maxRedirects ?? 5;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs);
  const onParentAbort = () => controller.abort();
  options.parentSignal?.addEventListener('abort', onParentAbort, { once: true });

  const redirectChain: Array<{ from: string; to: string; status: number }> = [];
  let currentUrl = normalizeAndValidateUrl(initialUrl);

  try {
    for (let hop = 0; hop <= maxRedirects; hop++) {
      await assertHostnameNotPrivate(currentUrl.hostname, controller.signal);

      const response = await fetch(currentUrl.toString(), {
        method: options.method ?? 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'SecCheckOne/1.0 (+https://seccheck.one; Public-Passive-Check)',
          Accept: 'text/html,application/xhtml+xml,text/plain,*/*;q=0.8',
          ...(options.headers ?? {}),
        },
      });

      const isRedirect =
        response.status === 301 ||
        response.status === 302 ||
        response.status === 303 ||
        response.status === 307 ||
        response.status === 308;

      if (!isRedirect) {
        return {
          response,
          finalUrl: currentUrl.toString(),
          redirectChain,
        };
      }

      const location = response.headers.get('location');
      // Drain body before moving to next hop
      try {
        await response.body?.cancel();
      } catch {
        // Ignore stream cancellation error
      }

      if (!location) {
        return {
          response,
          finalUrl: currentUrl.toString(),
          redirectChain,
        };
      }

      if (hop === maxRedirects) {
        throw new SsrfBlockedError('리다이렉트 횟수가 최대 허용치(5회)를 초과했습니다.', 'INVALID_INPUT');
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new SsrfBlockedError('유효하지 않은 리다이렉트 대상 URL입니다.', 'INVALID_INPUT');
      }

      const validatedNext = normalizeAndValidateUrl(nextUrl.toString());
      redirectChain.push({
        from: currentUrl.toString(),
        to: validatedNext.toString(),
        status: response.status,
      });
      currentUrl = validatedNext;
    }

    throw new SsrfBlockedError('리다이렉트 추적 중 오류가 발생했습니다.', 'INVALID_INPUT');
  } finally {
    clearTimeout(timer);
    options.parentSignal?.removeEventListener('abort', onParentAbort);
  }
}

export async function readBodyLimited(response: Response, maxBytes = 102400): Promise<string> {
  if (!response.body) {
    return '';
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const remaining = maxBytes - totalBytes;
        if (remaining <= 0) break;
        if (value.byteLength > remaining) {
          chunks.push(value.subarray(0, remaining));
          totalBytes += remaining;
          break;
        }
        chunks.push(value);
        totalBytes += value.byteLength;
      }
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      // Ignore cancel error
    }
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}
