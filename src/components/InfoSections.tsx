import { useState } from 'react';
import {
  FileCode2,
  Globe,
  Lock,
  MailCheck,
  ShieldCheck,
  Cookie,
} from 'lucide-react';

const COVERAGE_AREAS = [
  {
    icon: Lock,
    title: '01. 전송 계층 보안',
    summary: 'HTTPS 암호화 응답, 평문 HTTP 접속 시 301/308 자동 리다이렉트, HSTS 정책 강도를 검증합니다.',
  },
  {
    icon: ShieldCheck,
    title: '02. 인증서 수명 주기',
    summary: '공개 인증서 투명성(CT) 로그를 조회해 TLS 인증서 만료 잔여일(D-Day)과 발급 기관을 확인합니다.',
  },
  {
    icon: FileCode2,
    title: '03. 보안 헤더 및 버전 은닉',
    summary: 'CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP 및 Server 노출을 진단합니다.',
  },
  {
    icon: Cookie,
    title: '04. 첫 페이지 쿠키 분석',
    summary: '초기 응답의 Set-Cookie 헤더를 개별 분리해 Secure, HttpOnly, SameSite 속성 누락을 점검합니다.',
  },
  {
    icon: MailCheck,
    title: '05. DNS 및 이메일 위조 방지',
    summary: 'Cloudflare DoH로 A/AAAA, MX, SPF(v=spf1), DMARC(v=DMARC1), CAA 레코드를 병렬 검증합니다.',
  },
  {
    icon: Globe,
    title: '06. 공개 정책 파일',
    summary: 'security.txt 제보 연락처 게시 여부와 robots.txt 내 관리자 경로 노출 여부를 탐지합니다.',
  },
];

export function InfoSections() {
  const [activeTab, setActiveTab] = useState<'principles' | 'architecture'>('principles');

  return (
    <div className="no-print space-y-16 pt-8 border-t border-slate-200 dark:border-slate-700">
      <section id="coverage" className="space-y-6">
        <div className="space-y-1.5">
          <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-50">점검 범위 (6대 보안 영역)</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            일반 방문자가 브라우저에서 확인할 수 있는 공개 응답과 표준 DNS·CT 로그만을 비침습적으로 분석합니다.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {COVERAGE_AREAS.map((area) => {
            const Icon = area.icon;
            return (
              <div
                key={area.title}
                className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-5 space-y-2.5"
              >
                <div className="flex items-center gap-2.5 text-slate-900 dark:text-slate-50">
                  <Icon className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" aria-hidden="true" />
                  <h3 className="text-sm font-semibold">{area.title}</h3>
                </div>
                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">{area.summary}</p>
              </div>
            );
          })}
        </div>
      </section>

      <section id="privacy" className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-50">운영 원칙 및 아키텍처</h2>
            <p className="text-sm text-slate-600 dark:text-slate-300">
              무저장(Stateless) 설계와 다계층 SSRF 방어 체계를 기반으로 안전하게 동작합니다.
            </p>
          </div>

          <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800 rounded-lg self-start">
            <button
              type="button"
              onClick={() => setActiveTab('principles')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'principles'
                  ? 'bg-white text-slate-900 dark:bg-slate-700 dark:text-slate-50 shadow-xs'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              안전 · 무저장 원칙
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('architecture')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'architecture'
                  ? 'bg-white text-slate-900 dark:bg-slate-700 dark:text-slate-50 shadow-xs'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              시스템 구조
            </button>
          </div>
        </div>

        {activeTab === 'principles' ? (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl divide-y divide-slate-100 dark:divide-slate-800">
            <div className="p-5 grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">결과 무저장 (Zero-Retention)</h3>
                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  별도 데이터베이스를 두지 않으며 점검 결과는 응답 반환 즉시 메모리에서 소멸됩니다. 내보내기(Markdown/PDF/PNG) 역시 브라우저 내부에서만 처리됩니다.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">비침습 공개 조회</h3>
                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  포트 스캔, 취약점 페이로드 주입, 관리자 경로 무차별 대입 탐색은 일체 수행하지 않으며 표준 80/443 공개 응답만 확인합니다.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">내부망 차단 및 속도 제한</h3>
                <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                  사설망·루프백·메타데이터 IP 및 DNS 우회 리다이렉트를 차단하며, 웹 점검·메일 헤더 분석은 IP당 분당 10회, 악성 여부 검사는 분당 4회로 요청을 제한합니다.
                </p>
              </div>
            </div>
          </div>
        ) : (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              <div className="space-y-2">
                <h3 className="font-semibold text-slate-900 dark:text-slate-50">병렬 처리 및 10초 응답 보장</h3>
                <p>
                  전체 점검 파이프라인은 9.5초 마스터 AbortController 하에서 HTTP/DoH(3.5초), CT 로그(5초) 개별 타임아웃을 격리해 단일 외부 소스 지연 시에도 나머지 결과를 정상 반환합니다.
                </p>
              </div>
              <div className="space-y-2">
                <h3 className="font-semibold text-slate-900 dark:text-slate-50">Cloudflare Workers 호환 구조</h3>
                <p>
                  표준 Web Fetch API, AbortController, Headers.getSetCookie(), SubtleCrypto 기반으로 작성되어 단일 엣지 워커 및 Node.js 환경 모두에서 동일하게 구동됩니다.
                </p>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
