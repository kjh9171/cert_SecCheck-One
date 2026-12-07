import type { CategoryResult, CheckItem } from '../types/scan.ts';
import { getGuide } from '../remediation/guides.ts';
import { safeFetchWithRedirects, SsrfBlockedError } from '../security/ssrf.ts';

export interface HttpScanOutput {
  finalUrl: string;
  transportCategory: CategoryResult;
  headersCategory: CategoryResult;
  setCookies: string[];
}

function extractSetCookies(headers: Headers): string[] {
  const maybeGetSetCookie = (headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof maybeGetSetCookie === 'function') {
    return maybeGetSetCookie.call(headers);
  }
  const combined = headers.get('set-cookie');
  return combined ? [combined] : [];
}

function hasVersionNumber(val: string): boolean {
  return /\d+\.\d+/.test(val);
}

export async function runHttpAndHeaderScan(
  targetUrl: URL,
  parentSignal: AbortSignal
): Promise<HttpScanOutput> {
  const hostname = targetUrl.hostname;
  const pathWithQuery = `${targetUrl.pathname || '/'}${targetUrl.search || ''}`;
  const httpProbeUrl = `http://${hostname}${pathWithQuery}`;
  const httpsProbeUrl =
    targetUrl.protocol === 'https:'
      ? targetUrl.toString()
      : `https://${hostname}${pathWithQuery}`;

  const [httpProbeResult, httpsProbeResult] = await Promise.allSettled([
    safeFetchWithRedirects(httpProbeUrl, {
      method: 'GET',
      timeoutMs: 3500,
      parentSignal,
    }),
    safeFetchWithRedirects(httpsProbeUrl, {
      method: 'GET',
      timeoutMs: 3500,
      parentSignal,
    }),
  ]);

  // If SSRF was detected during redirect or DNS resolution, propagate immediately
  if (httpProbeResult.status === 'rejected' && httpProbeResult.reason instanceof SsrfBlockedError) {
    throw httpProbeResult.reason;
  }
  if (httpsProbeResult.status === 'rejected' && httpsProbeResult.reason instanceof SsrfBlockedError) {
    throw httpsProbeResult.reason;
  }

  // Drain response bodies to free sockets without reading full HTML
  if (httpProbeResult.status === 'fulfilled') {
    try {
      await httpProbeResult.value.response.body?.cancel();
    } catch {
      // Ignore stream cancel errors
    }
  }

  let httpsResponse: Response | null = null;
  let finalUrl = httpsProbeUrl;
  let setCookies: string[] = [];

  if (httpsProbeResult.status === 'fulfilled') {
    httpsResponse = httpsProbeResult.value.response;
    finalUrl = httpsProbeResult.value.finalUrl;
    setCookies = extractSetCookies(httpsResponse.headers);
    try {
      await httpsResponse.body?.cancel();
    } catch {
      // Ignore stream cancel errors
    }
  } else if (httpProbeResult.status === 'fulfilled') {
    finalUrl = httpProbeResult.value.finalUrl;
    if (finalUrl.startsWith('https://')) {
      httpsResponse = httpProbeResult.value.response;
      setCookies = extractSetCookies(httpsResponse.headers);
    } else {
      setCookies = extractSetCookies(httpProbeResult.value.response.headers);
    }
  }

  // 1. HTTPS access check
  const httpsGuide = getGuide('https-access');
  let httpsItem: CheckItem;
  if (httpsResponse && finalUrl.startsWith('https://')) {
    httpsItem = {
      id: 'https-access',
      name: 'HTTPS 접속 지원 여부',
      status: 'pass',
      currentValue: `HTTP ${httpsResponse.status} (${finalUrl})`,
      summary: 'HTTPS(TLS) 암호화 통신이 정상적으로 응답하고 있습니다.',
      remediation: '현재 HTTPS 연결이 정상 동작 중입니다. TLS 1.2/1.3 이상을 유지하세요.',
      snippets: httpsGuide.snippets,
    };
  } else {
    httpsItem = {
      id: 'https-access',
      name: 'HTTPS 접속 지원 여부',
      status: 'fail',
      currentValue: httpsProbeResult.status === 'rejected' ? 'HTTPS 연결 실패 또는 시간 초과' : finalUrl,
      summary: 'HTTPS 엔드포인트로 정상적인 암호화 접속을 확인할 수 없습니다.',
      remediation: httpsGuide.remediation,
      snippets: httpsGuide.snippets,
    };
  }

  // 2. HTTP -> HTTPS redirect check
  const redirectGuide = getGuide('http-to-https');
  let redirectItem: CheckItem;
  if (httpProbeResult.status === 'fulfilled') {
    const { finalUrl: httpFinalUrl, redirectChain } = httpProbeResult.value;
    const redirectedToHttps =
      httpFinalUrl.startsWith('https://') ||
      redirectChain.some((step) => step.to.startsWith('https://'));

    if (redirectedToHttps) {
      const firstRedirect = redirectChain.find((s) => s.to.startsWith('https://'));
      const isPermanent = firstRedirect?.status === 301 || firstRedirect?.status === 308;
      redirectItem = {
        id: 'http-to-https',
        name: 'HTTP → HTTPS 자동 리다이렉트',
        status: isPermanent ? 'pass' : 'warn',
        currentValue: firstRedirect
          ? `${firstRedirect.status} → ${firstRedirect.to}`
          : httpFinalUrl,
        summary: isPermanent
          ? '평문 HTTP 접속 시 영구 리다이렉트(301/308)를 통해 HTTPS로 안전하게 전환됩니다.'
          : 'HTTPS로 이동하지만 영구 리다이렉트(301/308)가 아닌 임시 상태 코드가 사용되었습니다.',
        remediation: isPermanent
          ? '현재 HTTP에서 HTTPS로의 영구 리다이렉트가 올바르게 구성되어 있습니다.'
          : redirectGuide.remediation,
        snippets: redirectGuide.snippets,
      };
    } else {
      redirectItem = {
        id: 'http-to-https',
        name: 'HTTP → HTTPS 자동 리다이렉트',
        status: 'fail',
        currentValue: `리다이렉트 없음 (${httpFinalUrl})`,
        summary: 'http:// 접속 시 HTTPS로 자동 전환되지 않아 평문 통신 및 다운그레이드 위험이 있습니다.',
        remediation: redirectGuide.remediation,
        snippets: redirectGuide.snippets,
      };
    }
  } else {
    redirectItem = {
      id: 'http-to-https',
      name: 'HTTP → HTTPS 자동 리다이렉트',
      status: 'info',
      currentValue: 'HTTP(80) 포트 응답 없음 또는 시간 초과',
      summary: '평문 HTTP 포트가 닫혀 있거나 응답하지 않습니다. HTTPS 전용 서비스라면 안전할 수 있습니다.',
      remediation: redirectGuide.remediation,
      snippets: redirectGuide.snippets,
    };
  }

  // 3. HSTS check
  const hstsGuide = getGuide('hsts');
  const hstsHeader = httpsResponse?.headers.get('strict-transport-security') ?? null;
  let hstsItem: CheckItem;
  if (!httpsResponse) {
    hstsItem = {
      id: 'hsts',
      name: 'Strict-Transport-Security (HSTS)',
      status: 'error',
      currentValue: null,
      summary: 'HTTPS 응답을 수신하지 못해 HSTS 헤더를 확인할 수 없습니다.',
      remediation: hstsGuide.remediation,
      snippets: hstsGuide.snippets,
    };
  } else if (!hstsHeader) {
    hstsItem = {
      id: 'hsts',
      name: 'Strict-Transport-Security (HSTS)',
      status: 'fail',
      currentValue: null,
      summary: 'HSTS 헤더가 누락되어 최초 접속 시 SSL 스트리핑(다운그레이드) 공격에 노출될 수 있습니다.',
      remediation: hstsGuide.remediation,
      snippets: hstsGuide.snippets,
    };
  } else {
    const maxAgeMatch = /max-age=(\d+)/i.exec(hstsHeader);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const hasSubDomains = /includeSubDomains/i.test(hstsHeader);

    if (maxAge >= 15552000 && hasSubDomains) {
      hstsItem = {
        id: 'hsts',
        name: 'Strict-Transport-Security (HSTS)',
        status: 'pass',
        currentValue: hstsHeader,
        summary: '충분한 유효 기간과 하위 도메인 포함 옵션으로 HTTPS 접속을 강제하고 있습니다.',
        remediation: 'HSTS 정책이 안전하게 설정되어 있습니다.',
        snippets: hstsGuide.snippets,
      };
    } else if (maxAge > 0) {
      hstsItem = {
        id: 'hsts',
        name: 'Strict-Transport-Security (HSTS)',
        status: 'warn',
        currentValue: hstsHeader,
        summary:
          maxAge < 15552000
            ? 'HSTS가 적용되어 있으나 max-age가 권장 기준(6개월~1년 이상)보다 짧습니다.'
            : 'HSTS가 적용되어 있으나 includeSubDomains 지시어가 빠져 있습니다.',
        remediation: hstsGuide.remediation,
        snippets: hstsGuide.snippets,
      };
    } else {
      hstsItem = {
        id: 'hsts',
        name: 'Strict-Transport-Security (HSTS)',
        status: 'fail',
        currentValue: hstsHeader,
        summary: 'HSTS 헤더에 유효한 max-age 값이 지정되어 있지 않습니다.',
        remediation: hstsGuide.remediation,
        snippets: hstsGuide.snippets,
      };
    }
  }

  // Category 3: Security Headers + Server Exposure
  const targetHeaders = httpsResponse?.headers ?? (httpProbeResult.status === 'fulfilled' ? httpProbeResult.value.response.headers : null);
  const headerItems: CheckItem[] = [];

  if (!targetHeaders) {
    headerItems.push({
      id: 'headers-unavailable',
      name: '보안 헤더 조회 실패',
      status: 'error',
      currentValue: null,
      summary: '대상 서버로부터 HTTP 응답 헤더를 수신하지 못했습니다.',
      remediation: '대상 URL이 외부 인터넷에서 접근 가능한지 확인한 뒤 다시 점검해 주세요.',
    });
  } else {
    // 3.1 CSP
    const csp = targetHeaders.get('content-security-policy');
    const cspGuide = getGuide('csp');
    if (!csp) {
      headerItems.push({
        id: 'csp',
        name: 'Content-Security-Policy (CSP)',
        status: 'fail',
        currentValue: null,
        summary: 'CSP 헤더가 설정되어 있지 않아 XSS 스크립트 삽입 시 브라우저 차단이 어렵습니다.',
        remediation: cspGuide.remediation,
        snippets: cspGuide.snippets,
      });
    } else if (/unsafe-inline|unsafe-eval/i.test(csp)) {
      headerItems.push({
        id: 'csp',
        name: 'Content-Security-Policy (CSP)',
        status: 'warn',
        currentValue: csp,
        summary: "CSP가 적용되어 있으나 'unsafe-inline' 또는 'unsafe-eval' 지시어로 인해 보호 강도가 낮아질 수 있습니다.",
        remediation: cspGuide.remediation,
        snippets: cspGuide.snippets,
      });
    } else {
      headerItems.push({
        id: 'csp',
        name: 'Content-Security-Policy (CSP)',
        status: 'pass',
        currentValue: csp,
        summary: '콘텐츠 보안 정책(CSP)이 적용되어 허용되지 않은 리소스 및 스크립트 실행을 제어합니다.',
        remediation: 'CSP 정책이 적용되어 있습니다. 주기적으로 불필요한 허용 출처가 없는지 점검하세요.',
        snippets: cspGuide.snippets,
      });
    }

    // 3.2 X-Frame-Options
    const xfo = targetHeaders.get('x-frame-options');
    const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
    const xfoGuide = getGuide('x-frame-options');
    if (xfo && /^(deny|sameorigin)$/i.test(xfo.trim())) {
      headerItems.push({
        id: 'x-frame-options',
        name: 'X-Frame-Options',
        status: 'pass',
        currentValue: xfo,
        summary: '외부 사이트의 iframe 삽입(클릭재킹)을 차단하도록 설정되어 있습니다.',
        remediation: '클릭재킹 방어 헤더가 올바르게 적용되어 있습니다.',
        snippets: xfoGuide.snippets,
      });
    } else if (hasFrameAncestors) {
      headerItems.push({
        id: 'x-frame-options',
        name: 'X-Frame-Options',
        status: 'pass',
        currentValue: 'CSP frame-ancestors로 대체 적용됨',
        summary: 'X-Frame-Options 대신 최신 CSP frame-ancestors 지시어로 iframe 삽입을 제어하고 있습니다.',
        remediation: '구형 브라우저 호환성이 필요하다면 X-Frame-Options: SAMEORIGIN도 함께 병행할 수 있습니다.',
        snippets: xfoGuide.snippets,
      });
    } else {
      headerItems.push({
        id: 'x-frame-options',
        name: 'X-Frame-Options',
        status: xfo ? 'warn' : 'fail',
        currentValue: xfo,
        summary: xfo
          ? 'X-Frame-Options 값이 표준 권장값(DENY 또는 SAMEORIGIN)과 다릅니다.'
          : 'X-Frame-Options 및 CSP frame-ancestors가 없어 클릭재킹 위험에 노출될 수 있습니다.',
        remediation: xfoGuide.remediation,
        snippets: xfoGuide.snippets,
      });
    }

    // 3.3 X-Content-Type-Options
    const xcto = targetHeaders.get('x-content-type-options');
    const xctoGuide = getGuide('x-content-type-options');
    headerItems.push({
      id: 'x-content-type-options',
      name: 'X-Content-Type-Options',
      status: xcto?.trim().toLowerCase() === 'nosniff' ? 'pass' : 'fail',
      currentValue: xcto,
      summary:
        xcto?.trim().toLowerCase() === 'nosniff'
          ? 'MIME 스니핑 공격을 차단하는 nosniff 설정이 적용되어 있습니다.'
          : 'X-Content-Type-Options: nosniff 헤더가 누락되어 MIME 혼동 공격 위험이 있습니다.',
      remediation:
        xcto?.trim().toLowerCase() === 'nosniff'
          ? '안전하게 설정되어 있습니다.'
          : xctoGuide.remediation,
      snippets: xctoGuide.snippets,
    });

    // 3.4 Referrer-Policy
    const rp = targetHeaders.get('referrer-policy');
    const rpGuide = getGuide('referrer-policy');
    const strictReferrers = new Set([
      'no-referrer',
      'same-origin',
      'strict-origin',
      'strict-origin-when-cross-origin',
    ]);
    if (!rp) {
      headerItems.push({
        id: 'referrer-policy',
        name: 'Referrer-Policy',
        status: 'warn',
        currentValue: null,
        summary: 'Referrer-Policy 헤더가 명시되지 않아 브라우저 기본 정책에 의존하고 있습니다.',
        remediation: rpGuide.remediation,
        snippets: rpGuide.snippets,
      });
    } else {
      const normalizedRp = rp.split(',').map((s) => s.trim().toLowerCase()).pop() ?? '';
      const isStrong = strictReferrers.has(normalizedRp);
      headerItems.push({
        id: 'referrer-policy',
        name: 'Referrer-Policy',
        status: isStrong ? 'pass' : 'warn',
        currentValue: rp,
        summary: isStrong
          ? '외부 도메인 이동 시 전체 URL 경로가 노출되지 않도록 안전하게 제한하고 있습니다.'
          : '상대적으로 느슨한 Referrer-Policy가 설정되어 있어 URL 경로가 외부로 전달될 수 있습니다.',
        remediation: isStrong ? '안전하게 설정되어 있습니다.' : rpGuide.remediation,
        snippets: rpGuide.snippets,
      });
    }

    // 3.5 Permissions-Policy
    const pp = targetHeaders.get('permissions-policy') ?? targetHeaders.get('feature-policy');
    const ppGuide = getGuide('permissions-policy');
    headerItems.push({
      id: 'permissions-policy',
      name: 'Permissions-Policy',
      status: pp ? 'pass' : 'warn',
      currentValue: pp,
      summary: pp
        ? '브라우저 기능(카메라, 마이크, 위치정보 등) 권한 제어 정책이 설정되어 있습니다.'
        : 'Permissions-Policy 헤더가 없어 브라우저 민감 기능 사용 권한을 명시적으로 제한하지 않고 있습니다.',
      remediation: pp ? '필요한 기능만 최소 권한으로 허용되도록 유지하세요.' : ppGuide.remediation,
      snippets: ppGuide.snippets,
    });

    // 3.6 Cross-Origin-Opener-Policy
    const coop = targetHeaders.get('cross-origin-opener-policy');
    const coopGuide = getGuide('coop');
    const isStrongCoop =
      coop?.trim().toLowerCase() === 'same-origin' ||
      coop?.trim().toLowerCase() === 'same-origin-allow-popups';
    headerItems.push({
      id: 'coop',
      name: 'Cross-Origin-Opener-Policy (COOP)',
      status: isStrongCoop ? 'pass' : 'warn',
      currentValue: coop,
      summary: isStrongCoop
        ? '교차 출처 창 격리(COOP) 정책이 적용되어 있습니다.'
        : 'Cross-Origin-Opener-Policy 헤더가 설정되어 있지 않습니다.',
      remediation: isStrongCoop ? '안전하게 설정되어 있습니다.' : coopGuide.remediation,
      snippets: coopGuide.snippets,
    });

    // 3.7 Server Version Exposure
    const serverHeader = targetHeaders.get('server');
    const poweredBy = targetHeaders.get('x-powered-by');
    const aspNetVersion = targetHeaders.get('x-aspnet-version');
    const exposedDetails: string[] = [];
    if (serverHeader && hasVersionNumber(serverHeader)) {
      exposedDetails.push(`Server: ${serverHeader}`);
    }
    if (poweredBy) {
      exposedDetails.push(`X-Powered-By: ${poweredBy}`);
    }
    if (aspNetVersion) {
      exposedDetails.push(`X-AspNet-Version: ${aspNetVersion}`);
    }

    const serverGuide = getGuide('server-exposure');
    if (exposedDetails.length > 0) {
      headerItems.push({
        id: 'server-exposure',
        name: '서버 및 프레임워크 버전 노출 여부',
        status: 'warn',
        currentValue: exposedDetails.join(' | '),
        summary: '응답 헤더에 웹 서버 버전 또는 백엔드 프레임워크 정보가 노출되고 있습니다.',
        remediation: serverGuide.remediation,
        snippets: serverGuide.snippets,
      });
    } else {
      headerItems.push({
        id: 'server-exposure',
        name: '서버 및 프레임워크 버전 노출 여부',
        status: 'pass',
        currentValue: serverHeader ? `Server: ${serverHeader} (버전 미포함)` : '노출 헤더 없음',
        summary: '응답 헤더에 구체적인 서버 버전 번호나 프레임워크 배너가 노출되지 않습니다.',
        remediation: '현재 서버 버전 정보가 안전하게 은닉되어 있습니다.',
        snippets: serverGuide.snippets,
      });
    }
  }

  return {
    finalUrl,
    setCookies,
    transportCategory: {
      id: 'transport',
      name: '전송 계층 보안 (HTTPS / HSTS)',
      description: 'HTTPS 암호화 지원, 평문 HTTP 접속 시 자동 전환, HSTS 강제 정책을 점검합니다.',
      items: [httpsItem, redirectItem, hstsItem],
    },
    headersCategory: {
      id: 'headers',
      name: '보안 헤더 및 서버 버전 은닉',
      description: 'XSS·클릭재킹·MIME 스니핑 방어 헤더와 불필요한 서버 버전 노출 여부를 점검합니다.',
      items: headerItems,
    },
  };
}
