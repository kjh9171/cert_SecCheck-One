import type { CategoryResult, CheckItem } from '../types/scan.ts';
import { getGuide } from '../remediation/guides.ts';
import { readBodyLimited, safeFetchWithRedirects, SsrfBlockedError } from '../security/ssrf.ts';

const SENSITIVE_ROBOTS_PATTERNS: Array<{ keyword: string; regex: RegExp }> = [
  { keyword: '/admin', regex: /(^|[^a-z0-9])\/?admin([\/\-_?]|$)/i },
  { keyword: '/wp-admin', regex: /\/wp-admin(\/|$)/i },
  { keyword: '/administrator', regex: /\/administrator(\/|$)/i },
  { keyword: '/cms', regex: /\/cms(\/|$)/i },
  { keyword: '/manager', regex: /\/manager(\/|$)/i },
  { keyword: '/console', regex: /\/console(\/|$)/i },
  { keyword: '/backend', regex: /\/backend(\/|$)/i },
  { keyword: '/dashboard', regex: /\/dashboard(\/|$)/i },
  { keyword: '/phpmyadmin', regex: /\/phpmyadmin(\/|$)/i },
  { keyword: '/cpanel', regex: /\/cpanel(\/|$)/i },
  { keyword: '/internal', regex: /\/internal(\/|$)/i },
  { keyword: '/staff', regex: /\/staff(\/|$)/i },
  { keyword: '/system', regex: /\/system(\/|$)/i },
  { keyword: '/swagger', regex: /\/swagger(\/|$)/i },
];

async function fetchPublicTextFile(
  url: string,
  parentSignal: AbortSignal
): Promise<{ status: number; contentType: string; body: string } | null> {
  try {
    const res = await safeFetchWithRedirects(url, {
      method: 'GET',
      timeoutMs: 3500,
      parentSignal,
      headers: { Accept: 'text/plain,*/*;q=0.5' },
    });
    const contentType = res.response.headers.get('content-type') ?? '';
    const body = await readBodyLimited(res.response, 102_400);
    return { status: res.response.status, contentType, body };
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      throw err;
    }
    return null;
  }
}

function isLikelyHtml(contentType: string, body: string): boolean {
  if (contentType.toLowerCase().includes('text/html')) return true;
  const trimmed = body.trim().slice(0, 200).toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

function extractAdminPathsFromRobots(robotsBody: string): string[] {
  const found = new Set<string>();
  const lines = robotsBody.split(/\r?\n/);

  for (const rawLine of lines) {
    const noComment = rawLine.split('#')[0]?.trim() ?? '';
    if (!noComment) continue;

    const match = /^(?:disallow|allow)\s*:\s*(.+)$/i.exec(noComment);
    if (!match) continue;
    const pathVal = match[1].trim();
    if (!pathVal || pathVal === '/') continue;

    for (const pattern of SENSITIVE_ROBOTS_PATTERNS) {
      if (pattern.regex.test(pathVal)) {
        found.add(pathVal);
        break;
      }
    }
  }

  return Array.from(found).slice(0, 12);
}

export async function runPublicFilesScan(
  origin: string,
  parentSignal: AbortSignal
): Promise<CategoryResult> {
  const secTxtGuide = getGuide('security-txt');
  const robotsGuide = getGuide('robots-txt');

  const [wellKnownSecRes, rootSecRes, robotsRes] = await Promise.allSettled([
    fetchPublicTextFile(`${origin}/.well-known/security.txt`, parentSignal),
    fetchPublicTextFile(`${origin}/security.txt`, parentSignal),
    fetchPublicTextFile(`${origin}/robots.txt`, parentSignal),
  ]);

  for (const r of [wellKnownSecRes, rootSecRes, robotsRes]) {
    if (r.status === 'rejected' && r.reason instanceof SsrfBlockedError) {
      throw r.reason;
    }
  }

  const items: CheckItem[] = [];

  // 1. security.txt
  const wellKnownSec = wellKnownSecRes.status === 'fulfilled' ? wellKnownSecRes.value : null;
  const rootSec = rootSecRes.status === 'fulfilled' ? rootSecRes.value : null;

  const validWellKnown =
    wellKnownSec &&
    wellKnownSec.status === 200 &&
    !isLikelyHtml(wellKnownSec.contentType, wellKnownSec.body) &&
    /contact\s*:/i.test(wellKnownSec.body);

  const validRootSec =
    rootSec &&
    rootSec.status === 200 &&
    !isLikelyHtml(rootSec.contentType, rootSec.body) &&
    /contact\s*:/i.test(rootSec.body);

  if (validWellKnown || validRootSec) {
    const chosen = validWellKnown ? wellKnownSec! : rootSec!;
    const chosenPath = validWellKnown ? '/.well-known/security.txt' : '/security.txt';
    const contactLine =
      chosen.body
        .split(/\r?\n/)
        .find((l) => /^contact\s*:/i.test(l.trim()))
        ?.trim() ?? 'Contact 정보 확인됨';
    const expiresLine =
      chosen.body
        .split(/\r?\n/)
        .find((l) => /^expires\s*:/i.test(l.trim()))
        ?.trim() ?? null;

    let isExpired = false;
    if (expiresLine) {
      const dateStr = expiresLine.replace(/^expires\s*:\s*/i, '').trim();
      const parsedMs = Date.parse(dateStr);
      if (!Number.isNaN(parsedMs) && parsedMs < Date.now()) {
        isExpired = true;
      }
    }

    items.push({
      id: 'security-txt',
      name: 'security.txt (취약점 제보 안내)',
      status: isExpired ? 'warn' : 'pass',
      currentValue: `${chosenPath} (${contactLine}${expiresLine ? ` · ${expiresLine}` : ''})`,
      summary: isExpired
        ? `${chosenPath} 파일이 존재하나 Expires 만료 기한이 지나 갱신이 필요합니다.`
        : `${chosenPath} 경로에 RFC 9116 형식의 보안 연락처 정책이 올바르게 게시되어 있습니다.`,
      remediation: isExpired ? secTxtGuide.remediation : '보안 취약점 제보 창구가 표준에 맞게 제공되고 있습니다.',
      snippets: secTxtGuide.snippets,
    });
  } else {
    items.push({
      id: 'security-txt',
      name: 'security.txt (취약점 제보 안내)',
      status: 'warn',
      currentValue: null,
      summary: '/.well-known/security.txt 또는 /security.txt 파일이 발견되지 않았습니다.',
      remediation: secTxtGuide.remediation,
      snippets: secTxtGuide.snippets,
    });
  }

  // 2. robots.txt
  const robots = robotsRes.status === 'fulfilled' ? robotsRes.value : null;
  if (!robots || robots.status !== 200 || isLikelyHtml(robots.contentType, robots.body)) {
    items.push({
      id: 'robots-txt',
      name: 'robots.txt 관리자 경로 노출 여부',
      status: 'info',
      currentValue: robots ? `HTTP ${robots.status} (유효한 robots.txt 없음)` : 'robots.txt 없음',
      summary: '유효한 /robots.txt 파일이 존재하지 않아 관리자 경로 노출 위험이 확인되지 않았습니다.',
      remediation: robotsGuide.remediation,
      snippets: robotsGuide.snippets,
    });
  } else {
    const exposedAdminPaths = extractAdminPathsFromRobots(robots.body);
    if (exposedAdminPaths.length > 0) {
      items.push({
        id: 'robots-txt',
        name: 'robots.txt 관리자 경로 노출 여부',
        status: 'warn',
        currentValue: `노출된 경로: ${exposedAdminPaths.join(', ')}`,
        summary: `robots.txt 내에 관리자·내부 시스템으로 추정되는 경로(${exposedAdminPaths.length}건)가 명시되어 있어 공격 표면을 알려줄 수 있습니다.`,
        remediation: robotsGuide.remediation,
        snippets: robotsGuide.snippets,
      });
    } else {
      items.push({
        id: 'robots-txt',
        name: 'robots.txt 관리자 경로 노출 여부',
        status: 'pass',
        currentValue: '민감한 관리자 경로 미발견',
        summary: 'robots.txt가 정상 응답하며 /admin, /wp-admin 등 민감한 관리자 경로 키워드가 노출되지 않았습니다.',
        remediation: '현재 robots.txt에 민감한 관리자 경로가 노출되어 있지 않습니다.',
        snippets: robotsGuide.snippets,
      });
    }
  }

  return {
    id: 'publicFiles',
    name: '공개 정책 파일 (security.txt / robots.txt)',
    description: '취약점 제보 채널(security.txt) 제공 여부와 robots.txt 내 관리자 경로 노출 여부를 확인합니다.',
    items,
  };
}
