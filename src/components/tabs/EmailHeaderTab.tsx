import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  FileWarning,
  Loader2,
  Mail,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
} from 'lucide-react';
import type {
  AuthCheckResult,
  AuthMechanismResult,
  EmailHeaderAnalysisResult,
  ReceivedHop,
  SpoofRiskLevel,
} from '../../types/security.ts';
import { NORMAL_SAMPLE, PHISHING_SAMPLE } from '../../lib/emailSamples.ts';
import { requestEmailHeaderAnalysis, ScanApiError } from '../../utils/api.ts';

const MAX_INPUT_BYTES = 128 * 1024;
const HOP_COLLAPSE_THRESHOLD = 15;
const HOP_COLLAPSED_LIMIT = 8;

function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

const AUTH_RESULT_LABELS: Record<AuthMechanismResult, string> = {
  pass: '통과',
  fail: '실패',
  softfail: 'SoftFail',
  neutral: 'Neutral',
  none: '없음',
  unknown: '미정',
};

function authChipClass(result: AuthMechanismResult | null): string {
  if (result === null) return 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400';
  switch (result) {
    case 'pass':
      return 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300';
    case 'fail':
      return 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300';
    case 'softfail':
      return 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300';
    default:
      return 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300';
  }
}

const RISK_META: Record<
  SpoofRiskLevel,
  { label: string; chip: string; icon: typeof ShieldCheck }
> = {
  LOW: {
    label: '위험도 낮음',
    chip: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300',
    icon: ShieldCheck,
  },
  MEDIUM: {
    label: '위험도 보통',
    chip: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300',
    icon: ShieldAlert,
  },
  HIGH: {
    label: '위험도 높음',
    chip: 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300',
    icon: ShieldX,
  },
};

interface ErrorBannerState {
  message: string;
  retryAfter?: number;
}

export function EmailHeaderTab() {
  const [rawHeaders, setRawHeaders] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [result, setResult] = useState<EmailHeaderAnalysisResult | null>(null);
  const [errorBanner, setErrorBanner] = useState<ErrorBannerState | null>(null);
  const [hopsExpanded, setHopsExpanded] = useState(false);

  const inputBytes = utf8ByteLength(rawHeaders);
  const inputTooLarge = inputBytes > MAX_INPUT_BYTES;

  useEffect(() => {
    if (!errorBanner?.retryAfter || errorBanner.retryAfter <= 0) return;
    const timer = setInterval(() => {
      setErrorBanner((prev) => {
        if (!prev?.retryAfter || prev.retryAfter <= 1) {
          return prev ? { message: '제한 시간이 해제되었습니다. 다시 분석할 수 있습니다.' } : null;
        }
        const nextSec = prev.retryAfter - 1;
        return {
          message: `요청이 너무 많습니다. IP당 1분에 최대 10회 분석 가능합니다. (${nextSec}초 후 재시도 가능)`,
          retryAfter: nextSec,
        };
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [errorBanner?.retryAfter]);

  const rateLimitedActive = Boolean(errorBanner?.retryAfter && errorBanner.retryAfter > 0);

  const handleAnalyze = async () => {
    if (!rawHeaders.trim()) {
      setErrorBanner({ message: '분석할 메일 원문 헤더를 붙여넣어 주세요.' });
      return;
    }
    if (inputTooLarge) {
      setErrorBanner({ message: '메일 원문 헤더는 최대 128KB까지 분석할 수 있습니다.' });
      return;
    }

    setErrorBanner(null);
    setResult(null);
    setIsAnalyzing(true);
    setHopsExpanded(false);

    try {
      const payload = await requestEmailHeaderAnalysis(rawHeaders);
      setResult(payload);
    } catch (error) {
      if (error instanceof ScanApiError) {
        setErrorBanner({ message: error.message, retryAfter: error.retryAfterSeconds });
      } else {
        setErrorBanner({ message: '알 수 없는 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.' });
      }
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleReset = () => {
    setRawHeaders('');
    setResult(null);
    setErrorBanner(null);
    setHopsExpanded(false);
  };

  const loadSample = (sample: string) => {
    setRawHeaders(sample);
    setResult(null);
    setErrorBanner(null);
  };

  const visibleHops: ReceivedHop[] =
    result && result.hops.length > HOP_COLLAPSE_THRESHOLD && !hopsExpanded
      ? result.hops.slice(0, HOP_COLLAPSED_LIMIT)
      : (result?.hops ?? []);

  return (
    <div className="space-y-8">
      <section className="no-print space-y-3 max-w-2xl">
        <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-50 [text-wrap:balance]">
          메일 원문 헤더 분석
        </h1>
        <p className="text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          SMTP 원문 헤더를 붙여넣으면 SPF/DKIM/DMARC 판정, Received 홉 추적과 지연 시간, 발신 도메인 불일치 스푸핑 신호를 즉시 분석합니다. 원문은 서버에 저장되지 않고 메모리에서 분석 후 폐기됩니다.
        </p>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
          <span>최대 128KB</span>
          <span aria-hidden="true">·</span>
          <span>무저장(Stateless) 분석</span>
          <span aria-hidden="true">·</span>
          <span>IP당 분당 10회 제한</span>
        </div>
      </section>

      <section className="no-print bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 sm:p-8 space-y-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="raw-email-headers" className="block text-sm font-semibold text-slate-900 dark:text-slate-50">
              메일 원문 헤더 (Raw Email Headers)
            </label>
            <span
              className={`text-xs tabular-nums ${
                inputTooLarge
                  ? 'text-red-600 dark:text-red-400 font-semibold'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              {(inputBytes / 1024).toFixed(1)}KB / 128KB
            </span>
          </div>

          <textarea
            id="raw-email-headers"
            value={rawHeaders}
            onChange={(e) => {
              setRawHeaders(e.target.value);
              if (errorBanner && !rateLimitedActive) setErrorBanner(null);
            }}
            disabled={isAnalyzing}
            spellCheck={false}
            placeholder={'Received: from mail.example.net ...\nFrom: sender@example.com\nAuthentication-Results: ...'}
            rows={14}
            className={`w-full font-mono text-xs leading-relaxed p-4 bg-white dark:bg-slate-800 border rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600 resize-y transition-colors disabled:bg-slate-50 dark:disabled:bg-slate-800/60 ${
              errorBanner || inputTooLarge ? 'border-red-500' : 'border-slate-300 dark:border-slate-600'
            }`}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleAnalyze}
            disabled={isAnalyzing || inputTooLarge || rateLimitedActive}
            className="h-10 px-5 inline-flex items-center justify-center gap-2 text-sm font-semibold text-white bg-slate-900 dark:bg-blue-600 rounded-lg hover:bg-slate-800 dark:hover:bg-blue-500 disabled:bg-slate-400 dark:disabled:bg-slate-700 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-950"
          >
            {isAnalyzing ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>분석 중...</span>
              </>
            ) : (
              <>
                <Mail className="w-4 h-4" aria-hidden="true" />
                <span>헤더 분석 실행</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleReset}
            disabled={isAnalyzing}
            className="h-10 px-4 inline-flex items-center gap-1.5 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            초기화
          </button>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400 sm:ml-2">
            <span>샘플:</span>
            <button
              type="button"
              disabled={isAnalyzing}
              onClick={() => loadSample(NORMAL_SAMPLE)}
              className="text-slate-700 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 underline underline-offset-2 transition-colors disabled:opacity-50"
            >
              정상 메일
            </button>
            <button
              type="button"
              disabled={isAnalyzing}
              onClick={() => loadSample(PHISHING_SAMPLE)}
              className="text-slate-700 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 underline underline-offset-2 transition-colors disabled:opacity-50"
            >
              피싱 의심 메일
            </button>
          </div>
        </div>

        {errorBanner && (
          <div
            role="alert"
            className="flex items-start gap-3 p-4 rounded-lg bg-red-50 border border-red-200 text-red-900 dark:bg-red-950/60 dark:border-red-800 dark:text-red-200"
          >
            <AlertTriangle className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
            <p className="text-sm leading-relaxed">{errorBanner.message}</p>
          </div>
        )}
      </section>

      {isAnalyzing && (
        <section aria-live="polite" className="no-print space-y-5">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 flex items-center gap-3">
            <Loader2 className="w-4 h-4 animate-spin text-blue-600" aria-hidden="true" />
            <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
              헤더를 언폴딩하고 Received 홉과 인증 결과를 분석하고 있습니다...
            </span>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl divide-y divide-slate-100 dark:divide-slate-800">
            {Array.from({ length: 4 }).map((_, idx) => (
              <div key={idx} className="px-5 py-4 flex items-center gap-4 animate-pulse">
                <div className="w-16 h-4 bg-slate-200 dark:bg-slate-700 rounded" />
                <div className="flex-1 space-y-2">
                  <div className="w-2/3 h-4 bg-slate-200 dark:bg-slate-700 rounded" />
                  <div className="w-1/2 h-3.5 bg-slate-100 dark:bg-slate-800 rounded" />
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {!isAnalyzing && !result && (
        <section className="no-print bg-white dark:bg-slate-900 border border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-10 text-center space-y-2">
          <Mail className="w-8 h-8 text-slate-300 dark:text-slate-600 mx-auto" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-600 dark:text-slate-300">
            분석 결과가 이 영역에 표시됩니다.
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            메일 클라이언트에서 "원문 보기"로 복사한 헤더 전체를 붙여넣은 뒤 [헤더 분석 실행]을 누르거나 위의 샘플 버튼을 사용하세요.
          </p>
        </section>
      )}

      {!isAnalyzing && result && (
        <section className="space-y-6">
          {/* Summary badges */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              {result.authResults.length === 0 && (
                <span className="inline-flex items-center px-3 py-1.5 rounded-full text-xs font-semibold bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400">
                  Authentication-Results 없음
                </span>
              )}
              {(['spf', 'dkim', 'dmarc'] as const).map((mechanism) => {
                const auth = result.authResults.find((a: AuthCheckResult) => a.mechanism === mechanism);
                return (
                  <span
                    key={mechanism}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold ${authChipClass(
                      auth?.result ?? null
                    )}`}
                  >
                    <span className="uppercase font-mono">{mechanism}</span>
                    <span>
                      {auth ? AUTH_RESULT_LABELS[auth.result] : '미확인'}
                      {auth?.detail ? ` · ${auth.detail}` : ''}
                    </span>
                  </span>
                );
              })}
              <span
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-bold ${
                  RISK_META[result.riskLevel].chip
                }`}
              >
                {(() => {
                  const RiskIcon = RISK_META[result.riskLevel].icon;
                  return <RiskIcon className="w-3.5 h-3.5" aria-hidden="true" />;
                })()}
                {RISK_META[result.riskLevel].label}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-sm">
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-700 rounded-lg p-3 space-y-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">From 도메인</div>
                <div className="font-mono text-xs text-slate-900 dark:text-slate-100 break-all">
                  {result.fromDomain ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-700 rounded-lg p-3 space-y-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">Return-Path 도메인</div>
                <div className="font-mono text-xs text-slate-900 dark:text-slate-100 break-all">
                  {result.returnPathDomain ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-700 rounded-lg p-3 space-y-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">Reply-To 도메인</div>
                <div className="font-mono text-xs text-slate-900 dark:text-slate-100 break-all">
                  {result.replyToDomain ?? '—'}
                </div>
              </div>
            </div>

            {result.riskReasons.length > 0 && (
              <div className="text-xs text-slate-600 dark:text-slate-300 space-y-1">
                <div className="font-semibold text-slate-900 dark:text-slate-100">위험도 산출 근거</div>
                <ul className="list-disc pl-5 space-y-0.5">
                  {result.riskReasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Spoofing warnings */}
          {result.spoofingWarnings.length > 0 && (
            <div
              role="alert"
              className="flex items-start gap-3 p-5 rounded-xl bg-amber-50 border border-amber-300 dark:bg-amber-950/60 dark:border-amber-800"
            >
              <FileWarning className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1.5">
                <div className="text-sm font-bold text-amber-900 dark:text-amber-200">
                  스푸핑 의심 신호 감지
                </div>
                <ul className="text-sm text-amber-900 dark:text-amber-200 leading-relaxed space-y-1 list-disc pl-4">
                  {result.spoofingWarnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Received hop timeline */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-800/40 flex items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                  Received 홉 타임라인 (발신 → 수신)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  총 {result.receivedCount}개 홉 · 지연 시간은 인접 홉 타임스탬프 차이입니다.
                </p>
              </div>
              {result.hops.length > HOP_COLLAPSE_THRESHOLD && (
                <button
                  type="button"
                  onClick={() => setHopsExpanded((prev) => !prev)}
                  className="no-print px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  {hopsExpanded ? '접기' : `전체 보기 (${result.hops.length})`}
                </button>
              )}
            </div>

            {result.hops.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                Received 헤더가 없어 홉 추적할 수 없습니다. 메일 게이트웨이를 경유하지 않았거나 헤더가 제거되었을 수 있습니다.
              </div>
            ) : (
              <div className="max-h-[26rem] overflow-auto">
                <table className="w-full text-left text-sm">
                  <thead className="sticky top-0 bg-slate-50 dark:bg-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <tr>
                      <th scope="col" className="px-4 py-2.5 font-semibold whitespace-nowrap">#</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">From (송신)</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">By (수신)</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">IP</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">시각</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold whitespace-nowrap">지연 시간</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {visibleHops.map((hop) => (
                      <tr key={`${hop.hop}-${hop.raw.slice(0, 32)}`} className="align-top">
                        <td className="px-4 py-3 text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          {hop.hop}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 break-all">
                          {hop.from ?? '—'}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 break-all">
                          {hop.by ?? '—'}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 break-all">
                          {hop.ip ?? '—'}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300 break-all">
                          {hop.timestamp ?? '알 수 없음'}
                        </td>
                        <td className="px-4 py-3 text-xs tabular-nums whitespace-nowrap text-slate-700 dark:text-slate-300">
                          {hop.delaySeconds === null ? (
                            <span className="text-slate-400 dark:text-slate-500">알 수 없음</span>
                          ) : (
                            `${hop.delaySeconds.toFixed(3)}초`
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Key headers table */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-800/40">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">주요 헤더</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                파싱된 헤더 {result.headerCount}건 중 주요 키입니다. 값은 항상 텍스트로 이스케이프되어 표시됩니다.
              </p>
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {result.keyHeaders.map((entry) => (
                <div key={entry.key} className="px-5 py-3 grid grid-cols-1 sm:grid-cols-[10rem_1fr] gap-1 sm:gap-4">
                  <div className="text-xs font-semibold font-mono text-slate-500 dark:text-slate-400 uppercase break-all">
                    {entry.key}
                  </div>
                  <div className="text-sm text-slate-800 dark:text-slate-200 break-all whitespace-pre-wrap">
                    {entry.value}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
