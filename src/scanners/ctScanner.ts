import type { CategoryResult } from '../types/scan.ts';
import { getGuide } from '../remediation/guides.ts';

interface CrtShRecord {
  id?: number;
  issuer_name?: string;
  common_name?: string;
  name_value?: string;
  not_before?: string;
  not_after?: string;
}

function parseCrtDate(value: string | undefined): number | null {
  if (!value) return null;
  const iso = value.includes('T') ? value : `${value.replace(' ', 'T')}Z`;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

function formatKoreanDate(ms: number): string {
  const d = new Date(ms);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${day} (UTC)`;
}

function extractIssuerCn(issuerName: string | undefined): string {
  if (!issuerName) return '확인 불가';
  const cnMatch = /CN=([^,]+)/i.exec(issuerName);
  if (cnMatch) return cnMatch[1].trim();
  const oMatch = /O=([^,]+)/i.exec(issuerName);
  if (oMatch) return oMatch[1].trim();
  return issuerName.slice(0, 80);
}

export async function runCertificateScan(
  hostname: string,
  parentSignal: AbortSignal
): Promise<CategoryResult> {
  const certGuide = getGuide('cert-expiry');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  const onParentAbort = () => controller.abort();
  parentSignal.addEventListener('abort', onParentAbort, { once: true });

  try {
    const endpoint = `https://crt.sh/?q=${encodeURIComponent(hostname)}&output=json`;
    const res = await fetch(endpoint, {
      headers: {
        Accept: 'application/json',
        'User-Agent': 'SecCheckOne/1.0 (Public-CT-Lookup)',
      },
      signal: controller.signal,
    });

    if (!res.ok) {
      return {
        id: 'certificate',
        name: '인증서 수명 주기 (공개 CT 로그)',
        description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
        items: [
          {
            id: 'cert-expiry',
            name: 'TLS 인증서 만료일',
            status: 'error',
            currentValue: `crt.sh 응답 오류 (HTTP ${res.status})`,
            summary: '공개 인증서 투명성 로그 서버(crt.sh)가 일시적으로 응답하지 않아 만료일을 조회할 수 없습니다.',
            remediation: '잠시 후 다시 시도하거나, 서버에서 직접 openssl/인증서 관리 도구를 통해 만료일을 확인하세요.',
            snippets: certGuide.snippets,
          },
        ],
      };
    }

    const rawText = await res.text();
    let records: CrtShRecord[];
    try {
      const parsed: unknown = JSON.parse(rawText);
      records = Array.isArray(parsed) ? (parsed as CrtShRecord[]) : [];
    } catch {
      return {
        id: 'certificate',
        name: '인증서 수명 주기 (공개 CT 로그)',
        description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
        items: [
          {
            id: 'cert-expiry',
            name: 'TLS 인증서 만료일',
            status: 'error',
            currentValue: 'CT 로그 응답 파싱 실패',
            summary: 'crt.sh에서 반환된 데이터를 해석할 수 없습니다.',
            remediation: certGuide.remediation,
            snippets: certGuide.snippets,
          },
        ],
      };
    }

    const now = Date.now();
    const withDates = records
      .map((rec) => ({
        rec,
        notBeforeMs: parseCrtDate(rec.not_before),
        notAfterMs: parseCrtDate(rec.not_after),
      }))
      .filter((entry): entry is { rec: CrtShRecord; notBeforeMs: number | null; notAfterMs: number } => entry.notAfterMs !== null);

    if (withDates.length === 0) {
      return {
        id: 'certificate',
        name: '인증서 수명 주기 (공개 CT 로그)',
        description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
        items: [
          {
            id: 'cert-expiry',
            name: 'TLS 인증서 만료일',
            status: 'info',
            currentValue: '공개 CT 로그 이력 없음',
            summary: 'crt.sh 공개 로그에서 해당 호스트명의 인증서 발급 이력을 찾지 못했습니다.',
            remediation: certGuide.remediation,
            snippets: certGuide.snippets,
          },
        ],
      };
    }

    // Prefer currently active certificates sorted by latest not_before / not_after
    const active = withDates.filter(
      (e) => e.notAfterMs > now && (e.notBeforeMs === null || e.notBeforeMs <= now)
    );
    const pool = active.length > 0 ? active : withDates;
    pool.sort((a, b) => (b.notBeforeMs ?? b.notAfterMs) - (a.notBeforeMs ?? a.notAfterMs));

    const latest = pool[0];
    const daysRemaining = Math.ceil((latest.notAfterMs - now) / 86_400_000);
    const issuer = extractIssuerCn(latest.rec.issuer_name);
    const expiryDateStr = formatKoreanDate(latest.notAfterMs);

    if (daysRemaining <= 0) {
      return {
        id: 'certificate',
        name: '인증서 수명 주기 (공개 CT 로그)',
        description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
        items: [
          {
            id: 'cert-expiry',
            name: 'TLS 인증서 만료일',
            status: 'fail',
            currentValue: `만료됨 (${expiryDateStr}) · 발급기관: ${issuer}`,
            summary: '공개 CT 로그 기준 최신 인증서의 유효 기간이 이미 만료되었습니다.',
            remediation: certGuide.remediation,
            snippets: certGuide.snippets,
          },
        ],
      };
    }

    if (daysRemaining <= 30) {
      return {
        id: 'certificate',
        name: '인증서 수명 주기 (공개 CT 로그)',
        description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
        items: [
          {
            id: 'cert-expiry',
            name: 'TLS 인증서 만료일',
            status: 'warn',
            currentValue: `D-${daysRemaining} (${expiryDateStr}) · 발급기관: ${issuer}`,
            summary: `인증서 만료가 ${daysRemaining}일 남았습니다. 자동 갱신 설정이 정상 동작하는지 확인이 필요합니다.`,
            remediation: certGuide.remediation,
            snippets: certGuide.snippets,
          },
        ],
      };
    }

    return {
      id: 'certificate',
      name: '인증서 수명 주기 (공개 CT 로그)',
      description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
      items: [
        {
          id: 'cert-expiry',
          name: 'TLS 인증서 만료일',
          status: 'pass',
          currentValue: `D-${daysRemaining} (${expiryDateStr}) · 발급기관: ${issuer}`,
          summary: `인증서가 유효하며 만료까지 ${daysRemaining}일 남아 있습니다.`,
          remediation: '인증서 유효 기간이 충분합니다. 만료 전 자동 갱신 모니터링을 유지하세요.',
          snippets: certGuide.snippets,
        },
      ],
    };
  } catch {
    return {
      id: 'certificate',
      name: '인증서 수명 주기 (공개 CT 로그)',
      description: '공개 인증서 투명성(CT) 로그를 통해 TLS 인증서 만료일과 발급 기관을 확인합니다.',
      items: [
        {
          id: 'cert-expiry',
          name: 'TLS 인증서 만료일',
          status: 'error',
          currentValue: '조회 시간 초과 (5초)',
          summary: 'crt.sh 공개 로그 조회가 5초 제한 시간 내에 완료되지 않았습니다. 나머지 점검 항목은 정상 분석되었습니다.',
          remediation: '잠시 후 다시 점검하거나 서버 로컬에서 인증서 만료일을 직접 확인하세요.',
          snippets: certGuide.snippets,
        },
      ],
    };
  } finally {
    clearTimeout(timer);
    parentSignal.removeEventListener('abort', onParentAbort);
  }
}
