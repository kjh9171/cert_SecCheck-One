import { type FormEvent, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileText,
  Image as ImageIcon,
  Loader2,
  Printer,
  Search,
  Shield,
} from 'lucide-react';
import type { ScanErrorResponse, ScanResponse } from './types/scan.ts';
import { CategorySection, type FilterMode } from './components/CategorySection.tsx';
import { InfoSections } from './components/InfoSections.tsx';
import { downloadMarkdown, downloadPng } from './utils/exportReport.ts';

const SCAN_STAGE_MESSAGES = [
  '입력 주소 및 내부망 차단 정책을 확인하고 있습니다...',
  'HTTPS 연결, 리다이렉트 및 보안 헤더를 수집 중입니다...',
  '공개 인증서 투명성(CT) 로그와 DNS 레코드를 병렬 조회 중입니다...',
  'security.txt 및 robots.txt 정책 파일을 분석하고 있습니다...',
];

const QUICK_SAMPLES = ['example.com', 'cloudflare.com', 'mozilla.org'];

function isSafeHttpUrl(url: string): boolean {
  return url.startsWith('https://') || url.startsWith('http://');
}

function getScoreTone(score: number): { label: string; colorClass: string } {
  if (score >= 85) return { label: '양호', colorClass: 'text-emerald-700' };
  if (score >= 60) return { label: '보통', colorClass: 'text-amber-700' };
  return { label: '개선 필요', colorClass: 'text-red-700' };
}

export default function App() {
  const [urlInput, setUrlInput] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [errorBanner, setErrorBanner] = useState<{
    message: string;
    retryAfter?: number;
  } | null>(null);
  const [report, setReport] = useState<ScanResponse | null>(null);
  const [filter, setFilter] = useState<FilterMode>('all');
  const [forceExpanded, setForceExpanded] = useState<boolean | null>(null);
  const [isExportingPng, setIsExportingPng] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const urlInputRef = useRef<HTMLInputElement>(null);
  const reportCaptureRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!isScanning) return;
    const started = Date.now();
    const interval = setInterval(() => {
      setElapsedMs(Date.now() - started);
    }, 100);
    return () => clearInterval(interval);
  }, [isScanning]);

  useEffect(() => {
    if (!errorBanner?.retryAfter || errorBanner.retryAfter <= 0) return;
    const timer = setInterval(() => {
      setErrorBanner((prev) => {
        if (!prev?.retryAfter || prev.retryAfter <= 1) {
          return prev ? { message: '제한 시간이 해제되었습니다. 다시 점검을 시작할 수 있습니다.' } : null;
        }
        const nextSec = prev.retryAfter - 1;
        return {
          message: `요청이 너무 많습니다. IP당 1분에 최대 5회 점검 가능합니다. (${nextSec}초 후 재시도 가능)`,
          retryAfter: nextSec,
        };
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [errorBanner?.retryAfter]);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage((curr) => (curr === msg ? null : curr));
    }, 2800);
  };

  const handleResetToInput = () => {
    setErrorBanner(null);
    urlInputRef.current?.focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setErrorBanner({ message: '점검할 웹사이트 주소(URL)를 입력해 주세요.' });
      urlInputRef.current?.focus();
      return;
    }

    if (!authorized) {
      setErrorBanner({ message: '웹사이트 점검 권한 확인에 동의해 주세요.' });
      return;
    }

    setErrorBanner(null);
    setIsScanning(true);
    setElapsedMs(0);
    setFilter('all');
    setForceExpanded(null);

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: trimmed,
          authorized: true,
        }),
      });

      const payload = (await response.json()) as ScanResponse | ScanErrorResponse;

      if (!response.ok) {
        const errPayload = payload as ScanErrorResponse;
        const retryHeader = response.headers.get('Retry-After');
        const retrySec = errPayload.retryAfterSeconds ?? (retryHeader ? Number(retryHeader) : undefined);
        setErrorBanner({
          message: errPayload.error || '점검 요청을 처리하지 못했습니다.',
          retryAfter: Number.isFinite(retrySec) ? retrySec : undefined,
        });
        return;
      }

      setReport(payload as ScanResponse);
    } catch {
      setErrorBanner({
        message: '서버와의 통신이 원활하지 않습니다. 잠시 후 다시 시도해 주세요.',
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleExportMarkdown = () => {
    if (!report) return;
    downloadMarkdown(report);
    showToast('Markdown 리포트가 다운로드되었습니다.');
  };

  const handleExportPng = async () => {
    if (!report || !reportCaptureRef.current || isExportingPng) return;
    setIsExportingPng(true);
    try {
      await downloadPng(reportCaptureRef.current, report.meta.hostname);
      showToast('PNG 이미지가 저장되었습니다.');
    } catch {
      showToast('PNG 이미지 생성 중 오류가 발생했습니다.');
    } finally {
      setIsExportingPng(false);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  const stageIndex = Math.min(
    SCAN_STAGE_MESSAGES.length - 1,
    Math.floor(elapsedMs / 2000)
  );
  const progressPercent = Math.min(92, Math.round((elapsedMs / 9500) * 100));

  const rateLimitedActive = Boolean(errorBanner?.retryAfter && errorBanner.retryAfter > 0);
  const scoreTone = report ? getScoreTone(report.summary.score) : null;

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Top Bar Contract: 3 zones separated by gap-8 */}
      <header className="no-print bg-white border-b border-slate-200 sticky top-0 z-30">
        <div className="max-w-[1040px] mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#scanner"
            className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            SecCheck One
          </a>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
            <a
              href="#scanner"
              className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
            >
              보안 점검
            </a>
            <a
              href="#coverage"
              className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
            >
              점검 항목
            </a>
            <a
              href="#privacy"
              className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
            >
              무저장 원칙
            </a>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={handleResetToInput}
              className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2"
            >
              새 점검
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-[1040px] w-full mx-auto px-6 py-10 sm:py-12 space-y-12">
        {/* Hero & Scanner Form */}
        <section id="scanner" className="no-print space-y-6">
          <div className="space-y-3 max-w-2xl">
            <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 [text-wrap:balance]">
              원페이지 웹사이트 공개 보안 점검
            </h1>
            <p className="text-base text-slate-600 leading-relaxed">
              URL 입력과 점검 권한 확인만으로 HTTPS, 보안 헤더, 인증서 만료일, 쿠키, SPF/DMARC/CAA, 공개 정책 파일을 약 10초 내에 진단하고 환경별 수정 코드를 제공합니다.
            </p>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 pt-0.5">
              <span>회원가입 불필요</span>
              <span aria-hidden="true">·</span>
              <span>점검 결과 무저장(Stateless)</span>
              <span aria-hidden="true">·</span>
              <span>비침습 공개 정보 조회</span>
              <span aria-hidden="true">·</span>
              <span>IP당 분당 5회 제한</span>
            </div>
          </div>

          <form
            onSubmit={handleSubmit}
            className="bg-white border border-slate-200 rounded-xl p-6 sm:p-8 space-y-5"
          >
            <div className="space-y-2">
              <label htmlFor="target-url" className="block text-sm font-semibold text-slate-900">
                점검 대상 웹사이트 URL
              </label>
              <div className="flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1">
                  <Search
                    className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    ref={urlInputRef}
                    id="target-url"
                    type="text"
                    inputMode="url"
                    autoComplete="url"
                    placeholder="https://example.com"
                    value={urlInput}
                    onChange={(e) => {
                      setUrlInput(e.target.value);
                      if (errorBanner && !rateLimitedActive) setErrorBanner(null);
                    }}
                    disabled={isScanning}
                    className={`w-full h-11 pl-10 pr-4 font-mono text-sm bg-white border rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600 transition-colors disabled:bg-slate-50 disabled:text-slate-500 ${
                      errorBanner ? 'border-red-500' : 'border-slate-300'
                    }`}
                  />
                </div>

                <button
                  type="submit"
                  disabled={isScanning || rateLimitedActive}
                  className="h-11 px-6 inline-flex items-center justify-center gap-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:bg-slate-400 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                      <span className="tabular-nums">
                        점검 중 ({(elapsedMs / 1000).toFixed(1)}초)
                      </span>
                    </>
                  ) : (
                    <>
                      <Shield className="w-4 h-4" aria-hidden="true" />
                      <span>보안 점검 시작</span>
                    </>
                  )}
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 pt-1">
                <span>예시 입력:</span>
                {QUICK_SAMPLES.map((sample) => (
                  <button
                    key={sample}
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setUrlInput(`https://${sample}`);
                      setErrorBanner(null);
                    }}
                    className="font-mono text-slate-700 hover:text-blue-600 underline underline-offset-2 transition-colors disabled:opacity-50"
                  >
                    {sample}
                  </button>
                ))}
              </div>
            </div>

            <div className="pt-1 border-t border-slate-100">
              <label className="flex items-start gap-3 py-2 cursor-pointer select-none min-h-[44px]">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => {
                    setAuthorized(e.target.checked);
                    if (errorBanner && !rateLimitedActive) setErrorBanner(null);
                  }}
                  disabled={isScanning}
                  className="mt-0.5 w-4 h-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600 shrink-0"
                />
                <span className="text-sm text-slate-700 leading-snug">
                  본인은 입력한 웹사이트의 공개 보안 설정을 점검할 정당한 권한이 있음을 확인합니다.
                </span>
              </label>
            </div>

            {errorBanner && (
              <div
                role="alert"
                className="flex items-start gap-3 p-4 rounded-lg bg-red-50 border border-red-200 text-red-900"
              >
                <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" aria-hidden="true" />
                <p className="text-sm leading-relaxed">{errorBanner.message}</p>
              </div>
            )}
          </form>
        </section>

        {/* Scanning Skeleton State */}
        {isScanning && (
          <section aria-live="polite" className="no-print space-y-5">
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div className="text-sm font-medium text-slate-900">
                  {SCAN_STAGE_MESSAGES[stageIndex]}
                </div>
                <div className="text-xs font-mono text-slate-500 tabular-nums shrink-0">
                  {(elapsedMs / 1000).toFixed(1)}s / max 9.5s
                </div>
              </div>
              <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
                <div
                  className="h-full bg-blue-600 transition-all duration-150"
                  style={{ width: `${progressPercent}%` }}
                />
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100">
              {Array.from({ length: 6 }).map((_, idx) => (
                <div key={idx} className="px-5 py-4 flex items-center gap-4 animate-pulse">
                  <div className="w-20 h-4 bg-slate-200 rounded" />
                  <div className="flex-1 space-y-2">
                    <div className="w-48 h-4 bg-slate-200 rounded" />
                    <div className="w-3/4 h-3.5 bg-slate-100 rounded" />
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Completed Report Dashboard */}
        {!isScanning && report && (
          <div ref={reportCaptureRef} className="space-y-6">
            {/* Report Header & Actions */}
            <section className="print-surface bg-white border border-slate-200 rounded-xl p-6 space-y-5">
              <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
                <div className="space-y-1.5 min-w-0">
                  <div className="text-xs font-medium text-slate-500">공개 보안 점검 리포트</div>
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <h2 className="font-display text-2xl font-bold text-slate-900 break-all">
                      {report.meta.hostname}
                    </h2>
                    {isSafeHttpUrl(report.meta.finalUrl) && (
                      <a
                        href={report.meta.finalUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        data-export-ignore="true"
                        className="no-print inline-flex items-center gap-1 text-xs font-mono text-slate-500 hover:text-blue-600 transition-colors"
                      >
                        <span className="truncate max-w-[260px]">{report.meta.finalUrl}</span>
                        <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      </a>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 tabular-nums">
                    <span>점검 일시: {new Date(report.meta.checkedAt).toLocaleString('ko-KR')}</span>
                    <span aria-hidden="true">·</span>
                    <span>소요 시간: {(report.meta.durationMs / 1000).toFixed(2)}초</span>
                  </div>
                </div>

                {/* Export Buttons */}
                <div
                  className="no-print flex flex-wrap items-center gap-2 shrink-0"
                  data-export-ignore="true"
                >
                  <button
                    type="button"
                    onClick={handleExportMarkdown}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Markdown (.md)</span>
                  </button>
                  <button
                    type="button"
                    onClick={handlePrint}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                  >
                    <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>인쇄 / PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleExportPng}
                    disabled={isExportingPng}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:bg-slate-400 transition-colors whitespace-nowrap shrink-0"
                  >
                    {isExportingPng ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                        <span>이미지 생성 중...</span>
                      </>
                    ) : (
                      <>
                        <ImageIcon className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>PNG 저장</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* 4-Column KPI Summary Strip */}
              <div className="grid grid-cols-2 sm:grid-cols-4 border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 bg-slate-50/50">
                <div className="p-4 space-y-1">
                  <div className="text-xs font-medium text-slate-500">종합 보안 점수</div>
                  <div className="flex items-baseline gap-2">
                    <span className="font-display text-2xl font-bold text-slate-900 tabular-nums">
                      {report.summary.score}점
                    </span>
                    {scoreTone && (
                      <span className={`text-xs font-semibold ${scoreTone.colorClass}`}>
                        {scoreTone.label}
                      </span>
                    )}
                  </div>
                </div>
                <div className="p-4 space-y-1">
                  <div className="text-xs font-medium text-slate-500">통과 항목</div>
                  <div className="font-display text-2xl font-bold text-emerald-700 tabular-nums">
                    {report.summary.passCount}건
                  </div>
                </div>
                <div className="p-4 space-y-1">
                  <div className="text-xs font-medium text-slate-500">주의 항목</div>
                  <div className="font-display text-2xl font-bold text-amber-700 tabular-nums">
                    {report.summary.warnCount}건
                  </div>
                </div>
                <div className="p-4 space-y-1">
                  <div className="text-xs font-medium text-slate-500">취약 · 확인 불가</div>
                  <div className="font-display text-2xl font-bold text-red-700 tabular-nums">
                    {report.summary.failCount + report.summary.errorCount}건
                  </div>
                </div>
              </div>
            </section>

            {/* Filter & Expand Controls */}
            <div
              className="no-print flex flex-wrap items-center justify-between gap-3"
              data-export-ignore="true"
            >
              <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg">
                {(
                  [
                    { id: 'all', label: '전체 보기' },
                    { id: 'issues', label: `조치 필요 (${report.summary.failCount + report.summary.warnCount})` },
                    { id: 'pass', label: `통과 (${report.summary.passCount})` },
                    { id: 'other', label: `참고·오류 (${report.summary.infoCount + report.summary.errorCount})` },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setFilter(tab.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                      filter === tab.id
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setForceExpanded(true)}
                  className="px-3 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 bg-white border border-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  모두 펼치기
                </button>
                <button
                  type="button"
                  onClick={() => setForceExpanded(false)}
                  className="px-3 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 bg-white border border-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  모두 접기
                </button>
              </div>
            </div>

            {/* 6 Categories */}
            <div className="space-y-5">
              {report.categories.map((category) => (
                <CategorySection
                  key={category.id}
                  category={category}
                  filter={filter}
                  forceExpanded={forceExpanded}
                />
              ))}
            </div>
          </div>
        )}

        {/* Empty Initial Explanation + Architecture */}
        <InfoSections />
      </main>

      <footer className="no-print border-t border-slate-200 bg-white mt-12">
        <div className="max-w-[1040px] mx-auto px-6 py-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-xs text-slate-500">
          <span>SecCheck One · 무저장 공개 웹 보안 위생 점검 도구</span>
          <span className="inline-flex items-center gap-1.5">
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>점검 결과는 서버에 저장되지 않으며 브라우저에서만 내보낼 수 있습니다.</span>
          </span>
        </div>
      </footer>

      {toastMessage && (
        <div
          role="status"
          className="no-print fixed bottom-6 right-6 z-50 flex items-center gap-2 px-4 py-3 rounded-lg bg-slate-900 text-white text-xs font-medium shadow-lg"
        >
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
}
