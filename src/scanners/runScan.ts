import type { CategoryResult, CheckItem, ScanResponse, ScanSummary } from '../types/scan.ts';
import { normalizeAndValidateUrl, assertHostnameNotPrivate, SsrfBlockedError } from '../security/ssrf.ts';
import { runHttpAndHeaderScan } from './httpScanner.ts';
import { runCookieScan } from './cookieScanner.ts';
import { runCertificateScan } from './ctScanner.ts';
import { runDnsScan } from './dnsScanner.ts';
import { runPublicFilesScan } from './publicFilesScanner.ts';

function computeSummary(categories: CategoryResult[]): ScanSummary {
  let passCount = 0;
  let warnCount = 0;
  let failCount = 0;
  let infoCount = 0;
  let errorCount = 0;

  let earnedPoints = 0;
  let totalWeight = 0;

  for (const cat of categories) {
    for (const item of cat.items) {
      if (item.status === 'pass') {
        passCount++;
        earnedPoints += 1;
        totalWeight += 1;
      } else if (item.status === 'warn') {
        warnCount++;
        earnedPoints += 0.5;
        totalWeight += 1;
      } else if (item.status === 'fail') {
        failCount++;
        totalWeight += 1;
      } else if (item.status === 'info') {
        infoCount++;
      } else if (item.status === 'error') {
        errorCount++;
      }
    }
  }

  const score = totalWeight > 0 ? Math.round((earnedPoints / totalWeight) * 100) : 0;

  return {
    score,
    passCount,
    warnCount,
    failCount,
    infoCount,
    errorCount,
  };
}

function buildErrorFallbackCategory(
  id: CategoryResult['id'],
  name: string,
  description: string,
  errorMessage: string
): CategoryResult {
  const item: CheckItem = {
    id: `${id}-error`,
    name: `${name} 조회 실패`,
    status: 'error',
    currentValue: errorMessage,
    summary: '제한 시간 초과 또는 일시적 네트워크 오류로 해당 항목을 완료하지 못했습니다.',
    remediation: '대상 서버 응답 상태를 확인한 후 다시 점검해 주세요.',
  };
  return { id, name, description, items: [item] };
}

export async function runSecurityScan(rawUrl: string): Promise<ScanResponse> {
  const startedAt = Date.now();
  const parsedUrl = normalizeAndValidateUrl(rawUrl);

  const masterController = new AbortController();
  const masterTimer = setTimeout(() => masterController.abort(), 9500);

  try {
    // Pre-flight SSRF check on hostname via DoH
    await assertHostnameNotPrivate(parsedUrl.hostname, masterController.signal);

    const httpsOrigin = `https://${parsedUrl.hostname}`;

    const [httpSettled, certSettled, dnsSettled, filesSettled] = await Promise.allSettled([
      runHttpAndHeaderScan(parsedUrl, masterController.signal),
      runCertificateScan(parsedUrl.hostname, masterController.signal),
      runDnsScan(parsedUrl.hostname, masterController.signal),
      runPublicFilesScan(httpsOrigin, masterController.signal),
    ]);

    // Propagate SSRF violations even if caught inside parallel workers
    for (const res of [httpSettled, certSettled, dnsSettled, filesSettled]) {
      if (res.status === 'rejected' && res.reason instanceof SsrfBlockedError) {
        throw res.reason;
      }
    }

    const httpResult =
      httpSettled.status === 'fulfilled'
        ? httpSettled.value
        : {
            finalUrl: parsedUrl.toString(),
            setCookies: [] as string[],
            transportCategory: buildErrorFallbackCategory(
              'transport',
              '전송 계층 보안 (HTTPS / HSTS)',
              'HTTPS 접속 및 HSTS 설정을 점검합니다.',
              'HTTP/HTTPS 연결 시간 초과 또는 오류'
            ),
            headersCategory: buildErrorFallbackCategory(
              'headers',
              '보안 헤더 및 서버 버전 은닉',
              '보안 헤더 구성을 점검합니다.',
              'HTTP 응답 헤더 수신 실패'
            ),
          };

    const certCategory =
      certSettled.status === 'fulfilled'
        ? certSettled.value
        : buildErrorFallbackCategory(
            'certificate',
            '인증서 수명 주기 (공개 CT 로그)',
            '공개 CT 로그 기반 인증서 만료일을 점검합니다.',
            'CT 로그 조회 실패'
          );

    const cookieCategory = runCookieScan(httpResult.setCookies);

    const dnsCategory =
      dnsSettled.status === 'fulfilled'
        ? dnsSettled.value
        : buildErrorFallbackCategory(
            'dns',
            'DNS 및 이메일 위조 방지',
            'SPF, DMARC, CAA, MX 레코드를 점검합니다.',
            'DNS 조회 실패'
          );

    const publicFilesCategory =
      filesSettled.status === 'fulfilled'
        ? filesSettled.value
        : buildErrorFallbackCategory(
            'publicFiles',
            '공개 정책 파일 (security.txt / robots.txt)',
            'security.txt 및 robots.txt를 점검합니다.',
            '공개 정책 파일 조회 실패'
          );

    const categories: CategoryResult[] = [
      httpResult.transportCategory,
      certCategory,
      httpResult.headersCategory,
      cookieCategory,
      dnsCategory,
      publicFilesCategory,
    ];

    return {
      meta: {
        targetUrl: parsedUrl.toString(),
        finalUrl: httpResult.finalUrl,
        hostname: parsedUrl.hostname,
        checkedAt: new Date().toISOString(),
        durationMs: Date.now() - startedAt,
      },
      summary: computeSummary(categories),
      categories,
    };
  } finally {
    clearTimeout(masterTimer);
  }
}
