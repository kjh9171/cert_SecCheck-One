import type { CategoryResult, CheckItem } from '../types/scan.ts';
import { getGuide } from '../remediation/guides.ts';

interface ParsedCookie {
  name: string;
  hasSecure: boolean;
  hasHttpOnly: boolean;
  sameSite: string | null;
}

function parseSetCookieHeader(raw: string): ParsedCookie {
  const segments = raw.split(';').map((s) => s.trim());
  const firstPart = segments[0] ?? '';
  const eqIdx = firstPart.indexOf('=');
  const name = (eqIdx >= 0 ? firstPart.slice(0, eqIdx) : firstPart).trim() || '(이름 없음)';

  let hasSecure = false;
  let hasHttpOnly = false;
  let sameSite: string | null = null;

  for (let i = 1; i < segments.length; i++) {
    const attr = segments[i];
    const lower = attr.toLowerCase();
    if (lower === 'secure') {
      hasSecure = true;
    } else if (lower === 'httponly') {
      hasHttpOnly = true;
    } else if (lower.startsWith('samesite=')) {
      sameSite = attr.slice('samesite='.length).trim();
    }
  }

  return { name, hasSecure, hasHttpOnly, sameSite };
}

export function runCookieScan(setCookies: string[]): CategoryResult {
  const cookieGuide = getGuide('cookies');

  if (setCookies.length === 0) {
    return {
      id: 'cookies',
      name: '첫 페이지 쿠키 보안 속성',
      description: '초기 페이지 응답 시 발급되는 Set-Cookie 헤더의 Secure, HttpOnly, SameSite 속성을 점검합니다.',
      items: [
        {
          id: 'cookies-none',
          name: 'Set-Cookie 보안 플래그',
          status: 'info',
          currentValue: '발급된 쿠키 없음',
          summary: '첫 페이지(GET) 응답에서 Set-Cookie 헤더가 전송되지 않았습니다. 로그인 등 동적 요청 시에만 쿠키를 발급할 수 있습니다.',
          remediation: '인증 또는 세션 쿠키를 발급하는 API에서는 Secure, HttpOnly, SameSite 속성을 항상 지정하세요.',
          snippets: cookieGuide.snippets,
        },
      ],
    };
  }

  const items: CheckItem[] = setCookies.map((raw, idx) => {
    const parsed = parseSetCookieHeader(raw);
    const missingFlags: string[] = [];

    if (!parsed.hasSecure) missingFlags.push('Secure');
    if (!parsed.hasHttpOnly) missingFlags.push('HttpOnly');
    if (!parsed.sameSite) {
      missingFlags.push('SameSite');
    } else if (parsed.sameSite.toLowerCase() === 'none' && !parsed.hasSecure) {
      missingFlags.push('SameSite=None 시 Secure 필수');
    }

    const flagSummary = [
      `Secure: ${parsed.hasSecure ? 'O' : 'X'}`,
      `HttpOnly: ${parsed.hasHttpOnly ? 'O' : 'X'}`,
      `SameSite: ${parsed.sameSite ?? '미설정'}`,
    ].join(' / ');

    if (missingFlags.length === 0) {
      return {
        id: `cookie-${idx}`,
        name: `쿠키: ${parsed.name}`,
        status: 'pass',
        currentValue: flagSummary,
        summary: 'Secure, HttpOnly, SameSite 보안 속성이 모두 올바르게 설정되어 있습니다.',
        remediation: '쿠키 보안 플래그가 안전하게 구성되어 있습니다.',
        snippets: cookieGuide.snippets,
      };
    }

    const isCritical = !parsed.hasSecure || !parsed.hasHttpOnly;
    return {
      id: `cookie-${idx}`,
      name: `쿠키: ${parsed.name}`,
      status: isCritical ? 'fail' : 'warn',
      currentValue: flagSummary,
      summary: `누락된 보안 속성: ${missingFlags.join(', ')}. 네트워크 탈취 또는 스크립트 접근 위험이 있습니다.`,
      remediation: cookieGuide.remediation,
      snippets: cookieGuide.snippets,
    };
  });

  return {
    id: 'cookies',
    name: '첫 페이지 쿠키 보안 속성',
    description: '초기 페이지 응답 시 발급되는 Set-Cookie 헤더의 Secure, HttpOnly, SameSite 속성을 점검합니다.',
    items,
  };
}
