# SecCheck One

> **무저장(Stateless) 통합 보안 진단 콘솔** — 회원가입 없이 3개 탭(웹 점검 · 메일 헤더 분석 · 악성 여부 검사)으로 웹사이트 보안 위생, SPF/DKIM/DMARC 스푸핑 신호, URL·도메인·IP·해시 다중 엔진 평판을 즉시 진단합니다.

---

## 1. 서비스 기획

### 1.1 한 줄 정의

웹사이트 운영자가 자신의 사이트를 대상으로 **공개 정보만으로** 기본 보안 위생 상태를 즉시 점검하고, 항목별 조치 가이드까지 받을 수 있는 무료·무회원·무저장 진단 도구입니다.

### 1.2 문제 정의

| 문제 | 설명 |
|---|---|
| 진입 장벽 | 기존 취약점 점검 도구는 회원가입, 도메인 소유 인증, 유료 플랜, 복잡한 설정을 요구하는 경우가 많습니다. |
| 낮은 가시성 | 소규모 운영자는 HTTPS 리다이렉트 누락, HSTS/CSP 미설정, SPF/DMARC 미구성 같은 "기본기"의 결여를 인지하지 못합니다. |
| 결과 해석의 어려움 | 스캐너 출력이 기술적 원문으로만 제공되어 비전문가가 다음 행동을 알기 어렵습니다. |
| 개인정보 부담 | 점검 대상 URL과 결과가 서버에 저장되면 민감한 자산 정보가 남을 수 있습니다. |

### 1.3 타깃 사용자

- **1인 창업자 / 소규모 팀 개발자**: 배포 직후 기본 보안 설정을 자체 점검하고 싶은 사용자
- **보안 담당자 / 컨설턴트**: 고객사 사이트의 1차 스크리닝과 리포트가 필요한 사용자
- **비개발 운영자**: 마케팅 사이트·쇼핑몰 운영 중 Vercel/Cloudflare/카페24 등에서 보안 설정을 관리하는 사용자
- **수업·스터디**: 보안 헤더와 DNS 정책을 학습하려는 입문자

### 1.4 가치 제안

| 가치 | 구현 방식 |
|---|---|
| **즉시성** | 9.5초 마스터 타임아웃 예산 안에서 5개 스캐너를 병렬 실행, 진행 단계·경과 시간 표시 |
| **무저장·무계정** | 서버에 점검 결과를 저장하지 않으며(Stateless), 인증·세션·DB가 없음 |
| **해석 가능한 결과** | `pass / warn / fail / info / error` 5단계 판정 + 한국어 진단 요약 + Nginx·Cloudflare·Vercel 등 환경별 조치 스니펫 |
| **내보내기** | Markdown(.md), PNG 이미지, 인쇄/PDF로 리포트 공유 |
| **안전한 스캔** | SSRF 방어, 경로별 레이트 리밋(웹 점검·메일 헤더 분당 10회 / 악성 여부 검사 분당 4회), 응답 크기·시간 제한으로 대상·플랫폼 양쪽 보호 |

### 1.5 핵심 원칙

1. **공개 정보 기반** — 비인가 침투가 아닌, 누구나 접근 가능한 HTTP 응답·공개 DNS·공개 CT 로그·공개 정책 파일만 조회합니다.
2. **점검 권한 확인** — 모든 요청은 `authorized: true`(권한 확인 동의)가 있어야 처리됩니다.
3. **무저장** — 결과를 DB·파일·로그에 남기지 않고 응답으로만 반환합니다.
4. **안전 우선** — 내부망/로컬호스트/메타데이터 엔드포인트로 향하는 요청은 원천 차단합니다.
5. **낮은 운영 비용** — Cloudflare Workers + 정적 자산 배포로 서버리스 운영이 가능합니다.

### 1.6 서비스 범위

| 구분 | 내용 |
|---|---|
| **In-scope** | HTTPS·리다이렉트·HSTS, 보안 헤더, CT 로그 기반 인증서 만료일, 첫 페이지 쿠키 플래그, DNS/이메일 위조 방지(SPF·DMARC·CAA·MX·A/AAAA), security.txt·robots.txt |
| **Out-of-scope** | 취약점 익스플로잇/침투 테스트, 포트 스캔, 인증 뒤 화면·API 심층 점검, 지속 모니터링·알림, 결과 저장·이력 관리 |

---

## 2. 점검 항목 (6개 카테고리)

| 카테고리 | 점검 항목 | 판정 요약 |
|---|---|---|
| **전송 계층 보안** (`transport`) | HTTPS 접속 지원, HTTP→HTTPS 리다이렉트, HSTS | HTTPS 미응답·리다이렉트 미흡·HSTS 미설정 시 `fail/warn` |
| **인증서 수명 주기** (`certificate`) | TLS 인증서 만료일·발급 기관 (crt.sh 공개 CT 로그) | 만료 `fail`, D-30 이내 `warn`, 30일 초과 `pass` |
| **보안 헤더** (`headers`) | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, 서버/프레임워크 버전 노출 | 헤더 부재·약설정 시 `warn/fail` |
| **쿠키 보안** (`cookies`) | 첫 응답의 `Set-Cookie`에 대한 `Secure`, `HttpOnly`, `SameSite` 속성 | 플래그 누락 시 `warn/fail`, 쿠키 없음은 `info` |
| **DNS·이메일 위조 방지** (`dns`) | A/AAAA, MX, SPF, DMARC, CAA | 레코드 부재·정책 미흡 시 `warn/fail` |
| **공개 정책 파일** (`publicFiles`) | `/.well-known/security.txt` 또는 `/security.txt`(Expires 유효성), `robots.txt` 내 관리자 경로 노출 | 미존재·만료·민감 경로 노출 시 `warn`, 정상 시 `pass` |

각 항목은 다음 필드로 반환됩니다.

```ts
interface CheckItem {
  id: string;
  name: string;
  status: 'pass' | 'warn' | 'fail' | 'info' | 'error';
  currentValue: string | null;   // 실제 관찰값 (헤더 값, D-day, 레코드 등)
  summary: string;              // 한국어 진단 결과
  remediation: string;         // 조치 가이드
  snippets?: { label: string; code: string }[]; // Nginx / Cloudflare / Vercel 등
}
```

---

## 3. 아키텍처

### 3.1 전체 구성도

```mermaid
flowchart LR
  U[사용자 브라우저] -->|URL + 권한 동의| FE[React SPA<br/>Vite + Tailwind]
  FE -->|POST /api/scan| EDGE{실행 환경}

  EDGE -->|Node 런타임| EX[Express 서버<br/>server.ts]
  EDGE -->|Cloudflare| CF[Workers<br/>cloudflare/worker.ts]

  EX --> RL[레이트 리밋<br/>메모리 슬라이딩 윈도]
  CF --> RL2[레이트 리밋<br/>Workers Rate Limit 바인딩]

  RL --> ORCH[스캔 오케스트레이터<br/>runScan.ts]
  RL2 --> ORCH

  ORCH --> SSRF[SSRF 방어 계층<br/>ssrf.ts]
  ORCH --> P1[전송 계층·헤더]
  ORCH --> P2[인증서 CT 로그]
  ORCH --> P3[DNS·이메일 정책]
  ORCH --> P4[공개 정책 파일]

  P1 --> COOKIE[쿠키 플래그 분석]
  ORCH --> AGG[결과 집계·점수 산정]
  AGG -->|JSON 응답, 저장 없음| FE
```

### 3.2 실행 토폴로지

동일한 스캔 엔진(`src/scanners`, `src/security`, `src/middleware`)을 **두 가지 런타임**에서 재사용합니다.

| 구분 | Node / Express | Cloudflare Workers |
|---|---|---|
| 진입점 | `server.ts` | `cloudflare/worker.ts` |
| 정적 자산 | `dist/` (Express static) 또는 Vite 미들웨어(개발) | `ASSETS` 바인딩 (`wrangler.toml`) |
| 레이트 리밋 | 프로세스 메모리 슬라이딩 윈도우 | `SCAN_RATE_LIMITER` 바인딩(분당 10회), `THREAT_RATE_LIMITER` 바인딩(분당 4회) |
| 설정 | `.env` (`dotenv`), `PORT`, `NODE_ENV` | `cloudflare/wrangler.toml` |
| 실행 | `npm run dev` / `npm run build && npm start` | `vite build` 후 `wrangler deploy` |

> **Vercel 단일 배포**를 사용하는 경우 `api/scan.ts`(Serverless Function)가 `cloudflare/worker.ts`의 핸들러를 Node 요청/응답으로 감싸 동일한 스캔 엔진을 재사용합니다. 이 경우 별도 Worker 도메인이나 `VITE_API_BASE_URL` 설정이 필요 없습니다.

### 3.3 프론트엔드

- **React 19 + Vite 8 + Tailwind CSS 4**, 아이콘은 `lucide-react`, 애니메이션은 `motion`.
- **3탭 콘솔 셸**: `?tab=web|email|threat` URL 동기화(뒤로/앞으로 이동 지원), 다크/라이트 모드 토글(`localStorage` 저장), 세리프 타이포그래피(Noto Serif KR).
- **웹 점검 탭**: URL 입력, 권한 확인 체크박스, 예시 도메인 퀵 버튼.
- **스캔 중**: 단계별 메시지(`SCAN_STAGE_MESSAGES`)와 경과 시간/최대 9.5초 기준 진행 바, 스켈레톤.
- **결과 대시보드**: 종합 점수(85↑ 양호 / 60↑ 보통 / 미만 개선 필요), KPI 스트립(통과·주의·취약·확인 불가), 필터(전체/조치 필요/통과/참고·오류), 모두 펼치기·접기.
- **내보내기**: Markdown, PNG(`html-to-image`), 인쇄/PDF(브라우저 인쇄용 `no-print`/`print-surface` 클래스).

### 3.4 백엔드 및 스캔 엔진

요청 처리 순서:

1. JSON 파싱 (요청 본문 최대 **16KB**)
2. `authorized === true` 및 URL 문자열 검증
3. 클라이언트 IP 추출(`cf-connecting-ip` → `x-forwarded-for` → `x-real-ip`) 및 **SHA-256 해시 키**로 레이트 리밋
4. URL 정규화·검증 후 **DoH 선검사**로 호스트가 사설 IP로 해석되지 않는지 확인
5. 아래 스캐너를 `Promise.allSettled`로 **병렬 실행**
6. 카테고리 집계, 점수 산정, JSON 반환

| 모듈 | 역할 |
|---|---|
| `src/scanners/httpScanner.ts` | HTTP/HTTPS 프로브, 리다이렉트 체인, HSTS·헤더·서버 버전 검사 |
| `src/scanners/ctScanner.ts` | `crt.sh` JSON 조회로 최신 인증서 만료일·발급기관 산출 |
| `src/scanners/dnsScanner.ts` | Cloudflare DoH로 A/AAAA·MX·SPF·DMARC·CAA 조회 (멀티레벨 TLD 처리) |
| `src/scanners/cookieScanner.ts` | `Set-Cookie` 파싱 후 Secure/HttpOnly/SameSite 검사 |
| `src/scanners/publicFilesScanner.ts` | security.txt(Expires 포함), robots.txt 관리자 경로 패턴 분석 |
| `src/remediation/guides.ts` | 항목별 한국어 조치 가이드 + 환경별 코드 스니펫 |
| `src/utils/exportReport.ts` | Markdown/PNG 리포트 생성 |

### 3.5 병렬 실행과 타임아웃 예산

```
마스터 예산 9.5s (AbortController)
├─ DoH SSRF 선검사      최대 3s
├─ HTTP/HTTPS 프로브    각 3.5s
├─ CT 로그 (crt.sh)     최대 4.5s
├─ DNS DoH 쿼리        각 3.5s
└─ 공개 정책 파일        각 3.5s
```

- 개별 스캐너가 실패·타임아웃되어도 전체 점검은 계속되며, 해당 카테고리는 `error` 항목으로 대체됩니다.
- SSRF 위반은 개별 스캐너 내부에서 잡히더라도 오케스트레이터에서 **재전파**되어 요청 전체가 거부됩니다.

### 3.6 보안 설계

| 위협 | 대응 |
|---|---|
| **SSRF / 내부망 접근** | `http/https`만 허용, 포트 80·443만 허용, userinfo 포함 URL 거부, `localhost`·`.local`·`.internal` 등 차단, IPv4 CIDR 블록리스트(사설·루프백·링크로컬·메타데이터 등), IPv6 사설·매핑 주소 차단, DoH 사전 해석 검사, 리다이렉트마다 대상 재검증 |
| **요청 폭탄 / 자원 고갈** | 경로별 레이트 리밋(웹 10회·메일 10회·악성 4회/분), 9.5s 마스터 타임아웃, 개별 요청 타임아웃, 응답 본문 최대 100KB 제한, 요청 JSON 크기 제한(웹/악성 16KB, 메일 헤더 128KB) |
| **악성 응답 본문** | 본문은 스트림 취소 또는 크기 제한 읽기만 수행하고 HTML을 렌더링하지 않음 |
| **응답 헤더 위생** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, API `Cache-Control: no-store`, SPA CSP |
| **비인가 스캔 남용** | 점검 권한 동의 필수, 무저장으로 결과 보관 최소화 |
| **개인정보** | IP는 레이트 리밋 키 생성에만 메모리 내 사용(SHA-256 해시), 결과 미저장 |

> 참고: Node 런타임의 레이트 리밋은 프로세스 메모리 기반이므로 다중 인스턴스 수평 확장 시 인스턴스별로 동작합니다. 운영 환경에서는 Cloudflare Workers 바인딩 또는 외부 스토어(Redis 등) 사용을 권장합니다.

---

## 4. 디렉터리 구조

```
cert_SecCheck One/
├── index.html                # SPA 엔트리 (한국어 메타/OG 태그)
├── server.ts                 # Express 서버 (개발: Vite 미들웨어, 배포: dist 정적 서빙)
├── cloudflare/
│   ├── worker.ts             # Cloudflare Workers 진입점 (API + ASSETS 서빙)
│   └── wrangler.toml         # Workers 설정, 정적 자산, 레이트 리밋 바인딩
├── src/
│   ├── App.tsx               # 3탭 콘솔 셸 (탭/URL 동기화, 다크 모드 토글)
│   ├── main.tsx
│   ├── index.css
│   ├── components/           # CategorySection, CheckRow, InfoSections
│   ├── components/tabs/      # WebCheckTab, EmailHeaderTab, ThreatCheckTab
│   ├── lib/                  # validators(zod+SSRF), email-header-parser, virustotal 클라이언트, threatTarget
│   ├── server/               # apiRoutes(공유 핸들러), vercelFunction(어댑터)
│   ├── scanners/             # http, ct, dns, cookie, publicFiles, runScan
│   ├── security/ssrf.ts      # URL 검증·IP 차단·안전한 fetch·제한 읽기
│   ├── middleware/rateLimit.ts
│   ├── remediation/guides.ts
│   ├── types/                # scan.ts, security.ts (신규 API 타입)
│   └── utils/exportReport.ts
├── api/
│   ├── scan.ts               # Vercel Function: 웹 점검
│   └── analyze/              # Vercel Function: email-header.ts, threat.ts
├── vite.config.ts
├── tsconfig.json
├── package.json
└── bun.lock
```

---

## 5. API

### `POST /api/scan`

**Request**

```json
{
  "url": "example.com",
  "authorized": true
}
```

- `url`: `http://`/`https://` 포함 또는 생략 가능 (생략 시 `https://` 부여)
- `authorized`: 점검 권한 확인 동의 (필수)

**Response 200**

```json
{
  "meta": {
    "targetUrl": "https://example.com/",
    "finalUrl": "https://example.com/",
    "hostname": "example.com",
    "checkedAt": "2026-12-07T06:39:00.000Z",
    "durationMs": 1842
  },
  "summary": {
    "score": 78,
    "passCount": 9,
    "warnCount": 3,
    "failCount": 2,
    "infoCount": 1,
    "errorCount": 0
  },
  "categories": [
    {
      "id": "transport",
      "name": "전송 계층 보안 (HTTPS / HSTS)",
      "description": "HTTPS 접속 및 HSTS 설정을 점검합니다.",
      "items": []
    }
  ]
}
```

**오류 응답**

| HTTP | `code` | 의미 |
|---|---|---|
| 400 | `INVALID_INPUT` | JSON 형식 오류, URL 누락·형식 오류, 비표준 포트·인증정보 포함 등 |
| 400 | `UNAUTHORIZED_CHECK` | 권한 확인 동의 누락 |
| 400 | `SSRF_BLOCKED` | 내부망·로컬호스트·예약 IP로 해석되는 대상 |
| 429 | `RATE_LIMITED` | 웹 점검 IP당 1분 10회 초과 (`Retry-After`, `retryAfterSeconds` 제공) |
| 500 | `SCAN_FAILED` | 점검 중 일시 오류 |

```json
{
  "error": "요청이 너무 많습니다. IP당 1분에 최대 10회 점검 가능합니다. (43초 후 재시도 가능)",
  "code": "RATE_LIMITED",
  "retryAfterSeconds": 43
}
```

### `POST /api/analyze/email-header`

SMTP 원문 헤더를 받아 SPF/DKIM/DMARC 판정, Received 홉 추적, 스푸핑 의심 신호를 분석합니다. **원문은 서버에 저장되지 않으며 메모리에서 분석 후 폐기됩니다.**

**Request**

```json
{
  "rawHeaders": "Received: from ... \r\nFrom: ... \r\nAuthentication-Results: ..."
}
```

- `rawHeaders`: 메일 원문 헤더 전문 (최대 128KB, 제어 문자는 자동 정리)

**Response 200**

```json
{
  "riskLevel": "HIGH",
  "riskReasons": ["DMARC 검증 실패(dmarc=fail)"],
  "spoofingWarnings": ["From/Return-Path 도메인 불일치 ..."],
  "authResults": [{ "mechanism": "spf", "result": "pass", "detail": "smtp.mailfrom=..." }],
  "hops": [{ "hop": 1, "from": "...", "by": "...", "ip": "...", "timestamp": "...", "delaySeconds": 2 }],
  "keyHeaders": [{ "key": "from", "value": "..." }],
  "fromDomain": "example.kr",
  "returnPathDomain": "example.kr",
  "replyToDomain": null,
  "subject": "...",
  "headerCount": 18,
  "receivedCount": 3
}
```

**오류 응답**: `INVALID_INPUT`(400), `PAYLOAD_TOO_LARGE`(413), `RATE_LIMITED`(429, 분당 10회), `UPSTREAM_ERROR`(500)

### `POST /api/analyze/threat`

URL·도메인·IPv4/IPv6·파일 해시(MD5/SHA-1/SHA-256)를 VirusTotal API v3로 조회합니다. API 키(`VIRUSTOTAL_API_KEY`)는 **서버에만** 존재하며, 미설정 시 데모/목 데이터 없이 `503 SERVICE_UNAVAILABLE` 오류를 반환합니다(목 데이터로 실제 결과를 가장치지 않음). 조회 결과는 5분간 서버 메모리에 캐시됩니다.

**Request**

```json
{
  "input": "https://example.com/malicious or example.com or 1.1.1.1 or 64자리 hex 해시"
}
```

**Response 200**

```json
{
  "mode": "live",
  "found": true,
  "targetType": "url",
  "target": "https://example.com/malicious",
  "message": null,
  "stats": { "malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 5, "total": 69 },
  "engines": [{ "engine": "Kaspersky", "result": "malicious", "category": "malicious", "detection": "Virus:DOS/EICAR_Test_File" }],
  "cached": false,
  "analyzedAt": "2026-12-31T00:00:00.000Z"
}
```

- `found: false` → "미등록 대상(분석 이력 없음)" 상태
- 사설망·루프백·메타데이터 IP 대상 → `SSRF_BLOCKED`(400)
- VirusTotal 429 → `RATE_LIMITED`(429, 재시도 안내)

**오류 응답**: `INVALID_INPUT`(400), `SSRF_BLOCKED`(400), `RATE_LIMITED`(429, 분당 4회), `UPSTREAM_ERROR`(502/504)

---

## 6. 점수 산정

- `pass` = 1점, `warn` = 0.5점, `fail` = 0점
- `info`, `error`는 분모·분자에서 제외
- `score = round(획득 점수 / 평가 대상 항목 수 × 100)`

---

## 7. 설정

### Node 런타임 (`.env`)

| 변수 | 기본값 | 설명 |
|---|---|---|
| `PORT` | `3000` | Express 리슨 포트 |
| `NODE_ENV` | 미설정(개발) | `production`이면 `dist/` 정적 서빙, 아니면 Vite 미들웨어 모드 |
| `VITE_API_BASE_URL` | 미설정 | 프론트엔드가 호출할 백엔드 오리진. 미설정 시 현재 오리진의 `/api/*` 사용 |
| `VIRUSTOTAL_API_KEY` | 미설정 | VirusTotal API v3 키 (**서버 사이드 전용**). 미설정 시 악성 여부 검사는 `503 SERVICE_UNAVAILABLE` 반환 (데모 폴백 없음) |

### Cloudflare Workers (`cloudflare/wrangler.toml`)

| 항목 | 값 |
|---|---|
| `name` | `seccheck-one` |
| `main` | `worker.ts` |
| `assets.directory` / `binding` | `../dist` / `ASSETS` |
| `SCAN_RATE_LIMITER` | `ratelimit` 바인딩, `limit = 10`, `period = 60` |
| `THREAT_RATE_LIMITER` | `ratelimit` 바인딩, `limit = 4`, `period = 60` |
| `VIRUSTOTAL_API_KEY` | Worker secret(`wrangler secret put VIRUSTOTAL_API_KEY`)으로 설정 |

---

## 8. 실행 및 배포

**요구 사항:** Node.js 20+ (또는 Bun), npm

```bash
# 1) 의존성 설치
npm install

# 2) 개발 서버 (Express + Vite 미들웨어, http://localhost:3000)
npm run dev

# 3) 타입 체크
npm run lint

# 4) 프로덕션 빌드 및 실행
npm run build
NODE_ENV=production npm start
```

**Cloudflare Workers 배포**

```bash
npm run build
cd cloudflare
npx wrangler deploy
```

**Vercel 단일 배포 (프론트엔드 + API)** — 권장

`api/scan.ts`가 Vercel Serverless Function으로 `/api/scan`을 처리하므로 별도 Worker·도메인이 필요 없습니다.

1. Vercel 프로젝트에 그대로 배포합니다. (`vercel.json`: Vite 빌드 → `dist`, `api/scan.ts` `maxDuration` 30초)
2. `VITE_API_BASE_URL`은 설정하지 않아도 됩니다. (동일 오리진 `/api/scan` 호출)
3. 다른 오리진의 백엔드를 사용할 때만 `VITE_API_BASE_URL`을 지정합니다.

**Cloudflare Worker 분리 배포 (선택)**

1. Cloudflare Worker를 먼저 배포하고 Worker 도메인을 확인합니다.
2. Vercel 프로젝트 설정의 Environment Variables에 `VITE_API_BASE_URL=https://<worker-domain>`을 추가합니다.
3. `vercel.json`의 Vite 빌드 설정(`npm run build` → `dist`)으로 재배포합니다.

> `/api/*`는 CORS(`Access-Control-Allow-Origin: *`, `POST, OPTIONS`, `Content-Type`)를 허용하며, Worker·Express 모두 `OPTIONS` 프리플라이트에 `204`로 응답합니다. Vercel 단일 배포에서는 `/api/scan`이 `api/scan.ts`로 처리되며, Cloudflare Worker를 별도 백엔드로 사용할 때만 `VITE_API_BASE_URL`을 설정하면 됩니다.

---

## 9. 기술 스택

| 계층 | 사용 기술 |
|---|---|
| 프론트엔드 | React 19, Vite 8, Tailwind CSS 4, lucide-react, motion, html-to-image |
| 백엔드 (Node) | Express 4, tsx, dotenv |
| 백엔드 (Edge) | Cloudflare Workers, Workers Assets, Workers Rate Limiting |
| 언어/도구 | TypeScript 7, esbuild, zod(입력 검증) |
| 외부 공개 데이터 | 대상 사이트 HTTP 응답, Cloudflare DoH, crt.sh CT 로그, VirusTotal API v3(서버 사이드 전용) |

---

## 10. 향후 확장 제안

| 우선순위 | 아이디어 |
|---|---|
| P0 | 다중 인스턴스 환경의 레이트 리밋 외부화 (Redis / Durable Objects) |
| P1 | 점검 이력 저장(사용자 옵트인) 및 도메인 소유 확인 기반 심층 점검 |
| P1 | 국제화(en) 및 리포트 브랜딩(기관/고객사 로고) |
| P2 | ISMS-P / ISO 27001 체크리스트 매핑, 점검 항목 확장(CORS, SRI, DNSSEC, TLS 버전) |
| P2 | CI/CD 연동(GitHub Action) 및 정기 스캔 알림 |

---

_점검 결과는 서버에 저장되지 않으며, 브라우저에서만 내보낼 수 있습니다._
