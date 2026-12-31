import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Info,
  Loader2,
  Radar,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import type {
  EngineVerdict,
  EngineVerdictResult,
  ThreatScanResult,
  ThreatTargetType,
} from '../../types/security.ts';
import { THREAT_TARGET_TYPE_LABELS, detectThreatTargetType } from '../../lib/threatTarget.ts';
import { requestThreatScan, ScanApiError } from '../../utils/api.ts';

const SAMPLES: Array<{ label: string; value: string }> = [
  { label: 'URL', value: 'https://www.virustotal.com' },
  { label: '도메인', value: 'virustotal.com' },
  { label: 'IP', value: '1.1.1.1' },
  { label: '해시(MD5)', value: '44d88612fea8a8f36de82e1278abb02f' },
];

type EngineFilter = 'all' | 'malicious' | 'suspicious' | 'safe';

const ENGINE_FILTERS: Array<{ id: EngineFilter; label: string }> = [
  { id: 'all', label: '전체' },
  { id: 'malicious', label: '악성 탐지' },
  { id: 'suspicious', label: '의심' },
  { id: 'safe', label: '안전' },
];

const VERDICT_META: Record<
  EngineVerdictResult,
  { label: string; chip: string }
> = {
  malicious: { label: '악성', chip: 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300' },
  suspicious: { label: '의심', chip: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300' },
  harmless: { label: '안전', chip: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300' },
  undetected: { label: '미탐지', chip: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300' },
  timeout: { label: '시간 초과', chip: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300' },
  other: { label: '기타', chip: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300' },
};

function matchesFilter(verdict: EngineVerdictResult, filter: EngineFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'malicious') return verdict === 'malicious';
  if (filter === 'suspicious') return verdict === 'suspicious';
  return verdict === 'harmless' || verdict === 'undetected';
}

interface ErrorBannerState {
  message: string;
  retryAfter?: number;
}

export function ThreatCheckTab() {
  const [input, setInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<ThreatScanResult | null>(null);
  const [errorBanner, setErrorBanner] = useState<ErrorBannerState | null>(null);
  const [engineFilter, setEngineFilter] = useState<EngineFilter>('all');

  const detectedType = detectThreatTargetType(input);

  useEffect(() => {
    if (!errorBanner?.retryAfter || errorBanner.retryAfter <= 0) return;
    const timer = setInterval(() => {
      setErrorBanner((prev) => {
        if (!prev?.retryAfter || prev.retryAfter <= 1) {
          return prev ? { message: '제한 시간이 해제되었습니다. 다시 검사할 수 있습니다.' } : null;
        }
        const nextSec = prev.retryAfter - 1;
        return {
          message: `요청이 너무 많습니다. IP당 1분에 최대 4회 검사 가능합니다. (${nextSec}초 후 재시도 가능)`,
          retryAfter: nextSec,
        };
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [errorBanner?.retryAfter]);

  const rateLimitedActive = Boolean(errorBanner?.retryAfter && errorBanner.retryAfter > 0);

  const handleScan = async () => {
    const trimmed = input.trim();
    if (!trimmed) {
      setErrorBanner({ message: '검사할 대상(URL/도메인/IP/해시)을 입력해 주세요.' });
      return;
    }
    if (!detectThreatTargetType(trimmed)) {
      setErrorBanner({
        message:
          'URL(http/https), 도메인, IPv4/IPv6, MD5/SHA-1/SHA-256 해시 형식만 지원합니다. 입력 형식을 확인해 주세요.',
      });
      return;
    }

    setErrorBanner(null);
    setResult(null);
    setEngineFilter('all');
    setIsScanning(true);

    try {
      const payload = await requestThreatScan(trimmed);
      setResult(payload);
    } catch (error) {
      if (error instanceof ScanApiError) {
        setErrorBanner({ message: error.message, retryAfter: error.retryAfterSeconds });
      } else {
        setErrorBanner({ message: '알 수 없는 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.' });
      }
    } finally {
      setIsScanning(false);
    }
  };

  const handleReset = () => {
    setInput('');
    setResult(null);
    setErrorBanner(null);
    setEngineFilter('all');
  };

  const stats = result?.stats ?? null;
  const detectionPercent = stats && stats.total > 0 ? (stats.malicious / stats.total) * 100 : 0;

  const overallVerdict: 'safe' | 'suspicious' | 'malicious' | null = stats
    ? stats.malicious > 0
      ? 'malicious'
      : stats.suspicious > 0
        ? 'suspicious'
        : 'safe'
    : null;

  const verdictBadge =
    overallVerdict === 'malicious'
      ? { label: '악성', cls: 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300', icon: ShieldX }
      : overallVerdict === 'suspicious'
        ? { label: '의심', cls: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300', icon: ShieldAlert }
        : overallVerdict === 'safe'
          ? { label: '안전', cls: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300', icon: ShieldCheck }
          : null;

  const filteredEngines = (result?.engines ?? []).filter((engine) =>
    matchesFilter(engine.result, engineFilter)
  );

  return (
    <div className="space-y-8">
      <section className="no-print space-y-3 max-w-2xl">
        <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-50 [text-wrap:balance]">
          악성 여부 검사
        </h1>
        <p className="text-base text-slate-600 dark:text-slate-300 leading-relaxed">
          URL, 도메인, IP, 파일 해시(MD5/SHA-1/SHA-256)를 입력하면 VirusTotal 70여 개 보안 엔진의 평판 결과를 조회합니다. API 키는 서버에만 존재하며 조회 결과는 5분간 캐시됩니다.
        </p>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
          <span>VirusTotal API v3</span>
          <span aria-hidden="true">·</span>
          <span>사설망/메타데이터 IP 검사 차단(SSRF 방어)</span>
          <span aria-hidden="true">·</span>
          <span>IP당 분당 4회 제한</span>
        </div>
      </section>

      <section className="no-print bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 sm:p-8 space-y-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="threat-target" className="block text-sm font-semibold text-slate-900 dark:text-slate-50">
              검사 대상 (자동 형식 감지)
            </label>
            {detectedType && (
              <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-semibold bg-blue-100 text-blue-800 dark:bg-blue-950 dark:text-blue-300">
                {THREAT_TARGET_TYPE_LABELS[detectedType as ThreatTargetType]}로 감지됨
              </span>
            )}
          </div>

          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-slate-400 dark:text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                id="threat-target"
                type="text"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://example.com/page 또는 example.com 또는 1.1.1.1 또는 64자리 해시"
                value={input}
                onChange={(e) => {
                  setInput(e.target.value);
                  if (errorBanner && !rateLimitedActive) setErrorBanner(null);
                }}
                disabled={isScanning}
                className={`w-full h-11 pl-10 pr-4 font-mono text-sm bg-white dark:bg-slate-800 border rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600 transition-colors disabled:bg-slate-50 dark:disabled:bg-slate-800/60 ${
                  errorBanner ? 'border-red-500' : 'border-slate-300 dark:border-slate-600'
                }`}
              />
            </div>

            <button
              type="button"
              onClick={handleScan}
              disabled={isScanning || rateLimitedActive || !input.trim()}
              className="h-11 px-6 inline-flex items-center justify-center gap-2 text-sm font-semibold text-white bg-slate-900 dark:bg-blue-600 rounded-lg hover:bg-slate-800 dark:hover:bg-blue-500 disabled:bg-slate-400 dark:disabled:bg-slate-700 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-950"
            >
              {isScanning ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  <span>검사 중...</span>
                </>
              ) : (
                <>
                  <Radar className="w-4 h-4" aria-hidden="true" />
                  <span>악성 여부 검사</span>
                </>
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400 pt-1">
            <span>샘플:</span>
            {SAMPLES.map((sample) => (
              <button
                key={sample.label}
                type="button"
                disabled={isScanning}
                onClick={() => {
                  setInput(sample.value);
                  setErrorBanner(null);
                }}
                className="text-slate-700 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 underline underline-offset-2 transition-colors disabled:opacity-50"
              >
                {sample.label}
              </button>
            ))}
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

      {isScanning && (
        <section aria-live="polite" className="no-print bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 flex items-center gap-3">
          <Loader2 className="w-4 h-4 animate-spin text-blue-600" aria-hidden="true" />
          <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
            VirusTotal 다중 엔진 평판을 조회하고 있습니다... (최대 8초)
          </span>
        </section>
      )}

      {!isScanning && !result && (
        <section className="no-print bg-white dark:bg-slate-900 border border-dashed border-slate-300 dark:border-slate-700 rounded-xl p-10 text-center space-y-2">
          <Radar className="w-8 h-8 text-slate-300 dark:text-slate-600 mx-auto" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-600 dark:text-slate-300">
            검사 결과가 이 영역에 표시됩니다.
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            신규 URL/해시는 VirusTotal 미등록 상태로 안내될 수 있습니다.
          </p>
        </section>
      )}

      {!isScanning && result && (
        <section className="space-y-6">
          {result.mode === 'mock' && (
            <div
              role="status"
              className="flex items-start gap-3 p-4 rounded-xl bg-blue-50 border border-blue-300 dark:bg-blue-950/60 dark:border-blue-800"
            >
              <Info className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" aria-hidden="true" />
              <p className="text-sm text-blue-900 dark:text-blue-200 leading-relaxed">{result.message}</p>
            </div>
          )}

          {result.mode === 'live' && result.cached && (
            <div className="text-xs text-slate-500 dark:text-slate-400">
              5분 이내 동일 대상 조회 결과 캐시를 사용했습니다 (VirusTotal 쿼터 절약).
            </div>
          )}

          {!result.found ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-8 text-center space-y-3">
              <div className="w-12 h-12 mx-auto rounded-full bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
                <Info className="w-6 h-6 text-slate-400 dark:text-slate-500" aria-hidden="true" />
              </div>
              <div className="text-base font-semibold text-slate-900 dark:text-slate-50">
                미등록 대상 (분석 이력 없음)
              </div>
              <p className="text-sm text-slate-600 dark:text-slate-300 max-w-lg mx-auto leading-relaxed">
                VirusTotal에 아직 이 대상의 분석 이력이 없습니다. 신규 등록되었거나 분석 요청 이력이 없는 대상일 수 있으며, VirusTotal 콘솔에서 수동 분석을 요청한 뒤 다시 조회할 수 있습니다.
              </p>
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                {result.targetType} · {result.target}
              </div>
            </div>
          ) : (
            <>
              {/* Detection summary card */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl p-6 space-y-5">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                  <div className="space-y-1 min-w-0">
                    <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                      다중 엔진 탐지 요약
                    </div>
                    <div className="flex items-baseline gap-2">
                      <span className="font-display text-3xl font-bold text-slate-900 dark:text-slate-50 tabular-nums">
                        {stats?.malicious ?? 0}
                      </span>
                      <span className="text-sm text-slate-500 dark:text-slate-400 tabular-nums">
                        / {stats?.total ?? 0} 엔진 악성 탐지
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                      {result.targetType} · {result.target}
                    </div>
                  </div>

                  {verdictBadge && (
                    <div
                      className={`self-start inline-flex items-center gap-2 px-4 py-2 rounded-full text-sm font-bold ${verdictBadge.cls}`}
                    >
                      <verdictBadge.icon className="w-4 h-4" aria-hidden="true" />
                      <span>{verdictBadge.label}</span>
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                    <span>악성 탐지율</span>
                    <span>{detectionPercent.toFixed(1)}%</span>
                  </div>
                  <div
                    className="w-full h-2 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden"
                    role="progressbar"
                    aria-valuenow={Math.round(detectionPercent)}
                    aria-valuemin={0}
                    aria-valuemax={100}
                  >
                    <div
                      className={`h-full transition-all duration-300 ${
                        detectionPercent > 0 ? 'bg-red-500' : 'bg-emerald-500'
                      }`}
                      style={{ width: `${Math.max(detectionPercent, stats && stats.total > 0 ? 2 : 0)}%` }}
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 border border-slate-200 dark:border-slate-700 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-700 bg-slate-50/50 dark:bg-slate-800/40">
                  <div className="p-3 space-y-0.5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">악성</div>
                    <div className="text-lg font-bold text-red-700 dark:text-red-400 tabular-nums">
                      {stats?.malicious ?? 0}
                    </div>
                  </div>
                  <div className="p-3 space-y-0.5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">의심</div>
                    <div className="text-lg font-bold text-amber-700 dark:text-amber-400 tabular-nums">
                      {stats?.suspicious ?? 0}
                    </div>
                  </div>
                  <div className="p-3 space-y-0.5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">안전</div>
                    <div className="text-lg font-bold text-emerald-700 dark:text-emerald-400 tabular-nums">
                      {stats?.harmless ?? 0}
                    </div>
                  </div>
                  <div className="p-3 space-y-0.5">
                    <div className="text-xs text-slate-500 dark:text-slate-400">미탐지</div>
                    <div className="text-lg font-bold text-slate-600 dark:text-slate-300 tabular-nums">
                      {stats?.undetected ?? 0}
                    </div>
                  </div>
                </div>
              </div>

              {/* Engine results */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-800/40 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                  <h3 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                    엔진별 결과 ({result.engines.length}개)
                  </h3>
                  <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800 rounded-lg self-start">
                    {ENGINE_FILTERS.map((filter) => (
                      <button
                        key={filter.id}
                        type="button"
                        onClick={() => setEngineFilter(filter.id)}
                        className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                          engineFilter === filter.id
                            ? 'bg-white text-slate-900 dark:bg-slate-700 dark:text-slate-50 shadow-xs'
                            : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100'
                        }`}
                      >
                        {filter.label}
                      </button>
                    ))}
                  </div>
                </div>

                {filteredEngines.length === 0 ? (
                  <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                    선택한 필터에 해당하는 엔진 결과가 없습니다.
                  </div>
                ) : (
                  <div className="max-h-[30rem] overflow-auto">
                    <table className="w-full text-left text-sm">
                      <thead className="sticky top-0 bg-slate-50 dark:bg-slate-800 text-xs text-slate-500 dark:text-slate-400">
                        <tr>
                          <th scope="col" className="px-4 py-2.5 font-semibold">엔진</th>
                          <th scope="col" className="px-4 py-2.5 font-semibold whitespace-nowrap">판정</th>
                          <th scope="col" className="px-4 py-2.5 font-semibold">탐지명</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                        {filteredEngines.map((engine) => (
                          <tr key={engine.engine} className="align-top">
                            <td className="px-4 py-3 text-xs font-medium text-slate-800 dark:text-slate-200 break-all">
                              {engine.engine}
                            </td>
                            <td className="px-4 py-3">
                              <span
                                className={`inline-flex px-2.5 py-1 rounded-full text-xs font-semibold whitespace-nowrap ${
                                  VERDICT_META[engine.result].chip
                                }`}
                              >
                                {VERDICT_META[engine.result].label}
                              </span>
                            </td>
                            <td className="px-4 py-3 text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                              {engine.detection ?? engine.category ?? '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}
