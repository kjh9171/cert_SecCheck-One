import type { RemediationSnippet } from '../types/scan.ts';

export interface GuideEntry {
  remediation: string;
  snippets: RemediationSnippet[];
}

export const REMEDIATION_GUIDES: Record<string, GuideEntry> = {
  'https-access': {
    remediation:
      '웹 서버 또는 CDN(Cloudflare 등)에서 유효한 TLS 인증서를 발급·연결하여 모든 요청이 HTTPS(443 포트)로 안전하게 암호화되도록 구성하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `server {
  listen 443 ssl http2;
  server_name example.com;
  ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
  ssl_protocols       TLSv1.2 TLSv1.3;
}`,
      },
      {
        label: 'Cloudflare',
        code: `# Cloudflare 대시보드 > SSL/TLS > 개요
# 암호화 모드를 '전체(엄격)' (Full Strict)으로 설정하세요.`,
      },
    ],
  },
  'http-to-https': {
    remediation:
      '평문 HTTP(80 포트) 요청이 들어왔을 때 301 또는 308 영구 리다이렉트를 통해 즉시 HTTPS로 전환되도록 설정하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `server {
  listen 80;
  server_name example.com www.example.com;
  return 301 https://$host$request_uri;
}`,
      },
      {
        label: 'Cloudflare',
        code: `# Cloudflare 대시보드 > SSL/TLS > 에지 인증서
# '항상 HTTPS 사용 (Always Use HTTPS)' 토글을 활성화하세요.`,
      },
      {
        label: 'Vercel',
        code: `// Vercel은 기본적으로 모든 HTTP 요청을 HTTPS(308)로 자동 리다이렉트합니다.
// 커스텀 도메인 연결 후 SSL 발급 상태를 확인하세요.`,
      },
    ],
  },
  hsts: {
    remediation:
      'Strict-Transport-Security 헤더를 응답에 포함하여 브라우저가 최소 1년(31536000초) 동안 HTTPS로만 접속하도록 강제하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
      },
      {
        label: 'Cloudflare',
        code: `# SSL/TLS > 에지 인증서 > HTTP Strict Transport Security (HSTS)
# Max-Age: 12 months (31536000), Include subdomains: ON`,
      },
      {
        label: 'Vercel',
        code: `// vercel.json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload" }
      ]
    }
  ]
}`,
      },
    ],
  },
  'cert-expiry': {
    remediation:
      '만료 30일 전 자동 갱신(Certbot, ACME, Cloudflare Managed CA 등)이 정상 동작하는지 점검하고, 만료 시 즉시 새 인증서로 교체하세요.',
    snippets: [
      {
        label: 'Certbot',
        code: `# Let's Encrypt 자동 갱신 테스트 및 타이머 상태 확인
sudo certbot renew --dry-run
sudo systemctl status certbot.timer`,
      },
      {
        label: 'Cloudflare',
        code: `# Cloudflare Universal SSL을 사용 중인 경우 자동 갱신됩니다.
# 원본(Origin) 서버 인증서 만료일도 함께 점검하세요.`,
      },
    ],
  },
  csp: {
    remediation:
      'Content-Security-Policy 헤더를 정의해 신뢰할 수 있는 출처의 스크립트·스타일·리소스만 실행되도록 제한하여 XSS 피해를 차단하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'self';" always;`,
      },
      {
        label: 'Vercel',
        code: `// next.config.ts 또는 vercel.json headers
{
  "key": "Content-Security-Policy",
  "value": "default-src 'self'; object-src 'none'; frame-ancestors 'self';"
}`,
      },
    ],
  },
  'x-frame-options': {
    remediation:
      'X-Frame-Options 헤더를 DENY 또는 SAMEORIGIN으로 설정(또는 CSP frame-ancestors 지정)하여 클릭재킹 공격을 방지하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header X-Frame-Options "SAMEORIGIN" always;`,
      },
      {
        label: 'Vercel',
        code: `{ "key": "X-Frame-Options", "value": "SAMEORIGIN" }`,
      },
    ],
  },
  'x-content-type-options': {
    remediation:
      'X-Content-Type-Options: nosniff 헤더를 추가해 브라우저가 MIME 타입을 임의로 추측하여 악성 스크립트로 실행하는 것을 차단하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header X-Content-Type-Options "nosniff" always;`,
      },
      {
        label: 'Vercel',
        code: `{ "key": "X-Content-Type-Options", "value": "nosniff" }`,
      },
    ],
  },
  'referrer-policy': {
    remediation:
      'Referrer-Policy를 strict-origin-when-cross-origin 이상으로 설정해 외부 링크 이동 시 민감한 경로·쿼리 파라미터 유출을 방지하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
      },
      {
        label: 'Vercel',
        code: `{ "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" }`,
      },
    ],
  },
  'permissions-policy': {
    remediation:
      'Permissions-Policy 헤더를 통해 카메라, 마이크, 위치정보 등 불필요한 브라우저 권한 API 접근을 명시적으로 제한하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;`,
      },
      {
        label: 'Vercel',
        code: `{ "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }`,
      },
    ],
  },
  coop: {
    remediation:
      'Cross-Origin-Opener-Policy 헤더를 same-origin으로 설정해 외부 팝업 창을 통한 프로세스 간 메모리·컨텍스트 공유 공격을 완화하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `add_header Cross-Origin-Opener-Policy "same-origin" always;`,
      },
      {
        label: 'Vercel',
        code: `{ "key": "Cross-Origin-Opener-Policy", "value": "same-origin" }`,
      },
    ],
  },
  'server-exposure': {
    remediation:
      'Server 헤더의 상세 버전 번호 및 X-Powered-By 헤더를 제거해 공격자가 특정 소프트웨어 취약점을 탐색하지 못하게 하세요.',
    snippets: [
      {
        label: 'Nginx',
        code: `# nginx.conf (http 블록)
server_tokens off;
proxy_hide_header X-Powered-By;`,
      },
      {
        label: 'Express',
        code: `app.disable('x-powered-by');`,
      },
      {
        label: 'Next.js',
        code: `// next.config.ts
const nextConfig = {
  poweredByHeader: false,
};`,
      },
    ],
  },
  cookies: {
    remediation:
      '세션 및 인증 쿠키에는 반드시 Secure, HttpOnly, SameSite=Lax(또는 Strict) 속성을 함께 부여해 XSS 탈취 및 CSRF를 예방하세요.',
    snippets: [
      {
        label: 'Set-Cookie',
        code: `Set-Cookie: session_id=...; Path=/; HttpOnly; Secure; SameSite=Lax`,
      },
      {
        label: 'Express',
        code: `res.cookie('session_id', token, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
  path: '/',
});`,
      },
    ],
  },
  'dns-a-aaaa': {
    remediation:
      '도메인 DNS 영역에 유효한 IPv4(A) 및 가용 시 IPv6(AAAA) 레코드가 올바른 웹 서버 또는 CDN 엣지로 연결되어 있는지 확인하세요.',
    snippets: [
      {
        label: 'DNS 레코드',
        code: `@   IN A     203.0.113.10
@   IN AAAA  2001:db8::10`,
      },
    ],
  },
  'dns-mx': {
    remediation:
      '메일을 수신하는 도메인이라면 유효한 MX 레코드를 등록하고, 메일을 전혀 사용하지 않는 도메인이라면 Null MX(0 .) 설정을 검토하세요.',
    snippets: [
      {
        label: 'DNS (메일 미사용 시 Null MX)',
        code: `@   IN MX 0 .`,
      },
    ],
  },
  'dns-spf': {
    remediation:
      '도메인 TXT 레코드에 v=spf1 정책을 등록해 허용된 메일 서버만 이 도메인 명의로 이메일을 발송하도록 제한하세요.',
    snippets: [
      {
        label: 'DNS TXT (SPF)',
        code: `# 예: Google Workspace 사용 시
@   IN TXT "v=spf1 include:_spf.google.com -all"

# 메일을 전혀 발송하지 않는 도메인
@   IN TXT "v=spf1 -all"`,
      },
    ],
  },
  'dns-dmarc': {
    remediation:
      '_dmarc 하위 도메인에 v=DMARC1 TXT 레코드를 등록하고, 모니터링(p=none)을 거쳐 최종적으로 p=quarantine 또는 p=reject 정책을 적용하세요.',
    snippets: [
      {
        label: 'DNS TXT (_dmarc)',
        code: `_dmarc  IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; adkim=s; aspf=s"`,
      },
    ],
  },
  'dns-caa': {
    remediation:
      'DNS에 CAA 레코드를 추가해 지정된 인증기관(CA)만 해당 도메인의 TLS 인증서를 발급할 수 있도록 제한하세요.',
    snippets: [
      {
        label: 'DNS CAA',
        code: `@   IN CAA 0 issue "letsencrypt.org"
@   IN CAA 0 issue "pki.goog"
@   IN CAA 0 iodef "mailto:security@example.com"`,
      },
    ],
  },
  'security-txt': {
    remediation:
      '/.well-known/security.txt 파일을 배치해 보안 연구자가 취약점을 발견했을 때 안전하게 제보할 수 있는 공식 연락처를 제공하세요 (RFC 9116).',
    snippets: [
      {
        label: '/.well-known/security.txt',
        code: `Contact: mailto:security@example.com
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: ko, en
Canonical: https://example.com/.well-known/security.txt`,
      },
    ],
  },
  'robots-txt': {
    remediation:
      'robots.txt에 /admin, /wp-admin, /backend 등 민감한 관리자 경로를 명시하면 공격자에게 표적 경로를 알려주는 셈이 되므로 제거하고, 실제 접근 제어를 적용하세요.',
    snippets: [
      {
        label: '/robots.txt',
        code: `# 민감한 경로를 나열하는 대신 공개 크롤링 정책만 기재하고,
# 관리자 페이지는 IP 제한·인증·X-Robots-Tag로 보호하세요.
User-agent: *
Allow: /`,
      },
      {
        label: 'Nginx (검색 제외 헤더)',
        code: `location ^~ /admin {
  add_header X-Robots-Tag "noindex, nofollow" always;
  # 접근 제어(인증/IP 허용 목록) 필수 적용
}`,
      },
    ],
  },
};

export function getGuide(itemId: string): GuideEntry {
  return (
    REMEDIATION_GUIDES[itemId] ?? {
      remediation: '권장 보안 기준에 맞게 서버 또는 DNS 설정을 점검하세요.',
      snippets: [],
    }
  );
}
