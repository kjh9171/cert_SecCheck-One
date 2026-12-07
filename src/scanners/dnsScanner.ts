import type { CategoryResult, CheckItem } from '../types/scan.ts';
import type { DohAnswer, DohResponse } from '../security/ssrf.ts';
import { getGuide } from '../remediation/guides.ts';

const MULTI_LEVEL_SUFFIXES = new Set([
  'co.kr',
  'or.kr',
  'go.kr',
  'ac.kr',
  'ne.kr',
  're.kr',
  'co.uk',
  'org.uk',
  'ac.uk',
  'co.jp',
  'or.jp',
  'ne.jp',
  'com.au',
  'net.au',
  'org.au',
]);

function getApexDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_LEVEL_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function unquoteTxt(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/"\s*"/g, '');
  }
  return trimmed;
}

async function queryDoh(
  name: string,
  type: 'A' | 'AAAA' | 'MX' | 'TXT' | 'CAA',
  typeCode: number,
  parentSignal: AbortSignal
): Promise<DohAnswer[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  const onParentAbort = () => controller.abort();
  parentSignal.addEventListener('abort', onParentAbort, { once: true });

  try {
    const endpoint = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
    const res = await fetch(endpoint, {
      headers: { Accept: 'application/dns-json' },
      signal: controller.signal,
    });
    if (!res.ok) return [];
    const json = (await res.json()) as DohResponse;
    return (json.Answer ?? []).filter((ans) => ans.type === typeCode);
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
    parentSignal.removeEventListener('abort', onParentAbort);
  }
}

export async function runDnsScan(
  hostname: string,
  parentSignal: AbortSignal
): Promise<CategoryResult> {
  const apexDomain = getApexDomain(hostname);
  const hasSeparateApex = apexDomain !== hostname.toLowerCase();

  const [
    aRes,
    aaaaRes,
    mxHostRes,
    mxApexRes,
    txtHostRes,
    txtApexRes,
    dmarcHostRes,
    dmarcApexRes,
    caaHostRes,
    caaApexRes,
  ] = await Promise.all([
    queryDoh(hostname, 'A', 1, parentSignal),
    queryDoh(hostname, 'AAAA', 28, parentSignal),
    queryDoh(hostname, 'MX', 15, parentSignal),
    hasSeparateApex ? queryDoh(apexDomain, 'MX', 15, parentSignal) : Promise.resolve([]),
    queryDoh(hostname, 'TXT', 16, parentSignal),
    hasSeparateApex ? queryDoh(apexDomain, 'TXT', 16, parentSignal) : Promise.resolve([]),
    queryDoh(`_dmarc.${hostname}`, 'TXT', 16, parentSignal),
    hasSeparateApex ? queryDoh(`_dmarc.${apexDomain}`, 'TXT', 16, parentSignal) : Promise.resolve([]),
    queryDoh(hostname, 'CAA', 257, parentSignal),
    hasSeparateApex ? queryDoh(apexDomain, 'CAA', 257, parentSignal) : Promise.resolve([]),
  ]);

  const items: CheckItem[] = [];

  // 1. A / AAAA
  const aGuide = getGuide('dns-a-aaaa');
  const aList = aRes.map((r) => r.data.trim());
  const aaaaList = aaaaRes.map((r) => r.data.trim());
  if (aList.length > 0 || aaaaList.length > 0) {
    const parts: string[] = [];
    if (aList.length > 0) parts.push(`A: ${aList.slice(0, 4).join(', ')}`);
    if (aaaaList.length > 0) parts.push(`AAAA: ${aaaaList.slice(0, 3).join(', ')}`);
    items.push({
      id: 'dns-a-aaaa',
      name: 'DNS A / AAAA 레코드',
      status: 'pass',
      currentValue: parts.join(' | '),
      summary:
        aaaaList.length > 0
          ? 'IPv4(A) 및 IPv6(AAAA) DNS 레코드가 정상적으로 조회되었습니다.'
          : 'IPv4(A) 레코드가 정상적으로 조회되었습니다. (IPv6 AAAA 레코드는 미등록)',
      remediation: 'DNS 주소 레코드가 정상적으로 연결되어 있습니다.',
      snippets: aGuide.snippets,
    });
  } else {
    items.push({
      id: 'dns-a-aaaa',
      name: 'DNS A / AAAA 레코드',
      status: 'warn',
      currentValue: null,
      summary: '해당 호스트명에 대한 A 또는 AAAA 레코드를 찾지 못했습니다.',
      remediation: aGuide.remediation,
      snippets: aGuide.snippets,
    });
  }

  // 2. MX
  const mxGuide = getGuide('dns-mx');
  const mxRecords = mxHostRes.length > 0 ? mxHostRes : mxApexRes;
  const mxDomainLabel = mxHostRes.length > 0 ? hostname : apexDomain;
  const mxValues = mxRecords.map((r) => r.data.trim());
  if (mxValues.length > 0) {
    const isNullMx = mxValues.some((v) => v === '0 .' || v === '0.');
    items.push({
      id: 'dns-mx',
      name: 'MX 레코드 (메일 서버)',
      status: isNullMx ? 'pass' : 'info',
      currentValue: `${mxDomainLabel}: ${mxValues.slice(0, 4).join(', ')}`,
      summary: isNullMx
        ? '메일 미사용 도메인용 Null MX(0 .)가 명시적으로 설정되어 있습니다.'
        : '메일 수신용 MX 레코드가 등록되어 있습니다. 아래 SPF 및 DMARC 설정을 함께 확인하세요.',
      remediation: mxGuide.remediation,
      snippets: mxGuide.snippets,
    });
  } else {
    items.push({
      id: 'dns-mx',
      name: 'MX 레코드 (메일 서버)',
      status: 'info',
      currentValue: `${mxDomainLabel}: 등록된 MX 레코드 없음`,
      summary: '등록된 MX 레코드가 없습니다. 메일을 사용하지 않더라도 SPF/DMARC 차단 정책을 두는 것이 안전합니다.',
      remediation: mxGuide.remediation,
      snippets: mxGuide.snippets,
    });
  }

  // 3. SPF
  const spfGuide = getGuide('dns-spf');
  const txtPool = txtHostRes.length > 0 ? txtHostRes : txtApexRes;
  const spfDomainLabel = txtHostRes.length > 0 ? hostname : apexDomain;
  const spfRecords = txtPool
    .map((r) => unquoteTxt(r.data))
    .filter((txt) => /^v=spf1\b/i.test(txt));

  if (spfRecords.length === 0) {
    items.push({
      id: 'dns-spf',
      name: 'SPF 레코드 (발신자 정책)',
      status: 'fail',
      currentValue: `${spfDomainLabel}: SPF 레코드 없음`,
      summary: 'SPF(v=spf1) 레코드가 없어 공격자가 이 도메인으로 스푸핑 메일을 발송하기 쉽습니다.',
      remediation: spfGuide.remediation,
      snippets: spfGuide.snippets,
    });
  } else if (spfRecords.length > 1) {
    items.push({
      id: 'dns-spf',
      name: 'SPF 레코드 (발신자 정책)',
      status: 'fail',
      currentValue: spfRecords.join(' / '),
      summary: 'SPF 레코드가 2개 이상 중복 등록되어 RFC 표준에 따라 검증 실패(PermError)로 처리될 수 있습니다.',
      remediation: '기존 SPF TXT 레코드들을 하나의 v=spf1 레코드로 병합하세요.',
      snippets: spfGuide.snippets,
    });
  } else {
    const spf = spfRecords[0];
    const hasHardFail = /\s-all(\s|$)/i.test(spf);
    const hasSoftFail = /\s~all(\s|$)/i.test(spf);
    const hasPassAll = /\s\+?all(\s|$)/i.test(spf);

    if (hasPassAll) {
      items.push({
        id: 'dns-spf',
        name: 'SPF 레코드 (발신자 정책)',
        status: 'fail',
        currentValue: spf,
        summary: 'SPF 끝부분에 +all이 지정되어 모든 서버의 발신을 허용하므로 스푸핑 방어 효과가 없습니다.',
        remediation: spfGuide.remediation,
        snippets: spfGuide.snippets,
      });
    } else if (hasHardFail || hasSoftFail) {
      items.push({
        id: 'dns-spf',
        name: 'SPF 레코드 (발신자 정책)',
        status: 'pass',
        currentValue: spf,
        summary: hasHardFail
          ? '엄격한 SPF 정책(-all)이 적용되어 미인가 메일 서버 발신을 차단합니다.'
          : 'SPF SoftFail 정책(~all)이 적용되어 있습니다. DMARC와 함께 동작할 때 효과적입니다.',
        remediation: 'SPF 레코드가 올바르게 구성되어 있습니다.',
        snippets: spfGuide.snippets,
      });
    } else {
      items.push({
        id: 'dns-spf',
        name: 'SPF 레코드 (발신자 정책)',
        status: 'warn',
        currentValue: spf,
        summary: 'SPF 레코드는 존재하나 권장 종료 지시어(-all 또는 ~all)가 명확하지 않습니다.',
        remediation: spfGuide.remediation,
        snippets: spfGuide.snippets,
      });
    }
  }

  // 4. DMARC
  const dmarcGuide = getGuide('dns-dmarc');
  const dmarcPool = dmarcHostRes.length > 0 ? dmarcHostRes : dmarcApexRes;
  const dmarcTarget = dmarcHostRes.length > 0 ? `_dmarc.${hostname}` : `_dmarc.${apexDomain}`;
  const dmarcRecords = dmarcPool
    .map((r) => unquoteTxt(r.data))
    .filter((txt) => /^v=DMARC1\b/i.test(txt));

  if (dmarcRecords.length === 0) {
    items.push({
      id: 'dns-dmarc',
      name: 'DMARC 레코드 (도메인 인증)',
      status: 'fail',
      currentValue: `${dmarcTarget}: 없음`,
      summary: 'DMARC 정책이 없어 도메인 사칭 피싱 메일에 대한 수신 측 차단/격리 지침이 없습니다.',
      remediation: dmarcGuide.remediation,
      snippets: dmarcGuide.snippets,
    });
  } else {
    const dmarc = dmarcRecords[0];
    const policyMatch = /\bp=([a-z]+)/i.exec(dmarc);
    const policy = policyMatch ? policyMatch[1].toLowerCase() : 'unknown';

    if (policy === 'reject' || policy === 'quarantine') {
      items.push({
        id: 'dns-dmarc',
        name: 'DMARC 레코드 (도메인 인증)',
        status: 'pass',
        currentValue: dmarc,
        summary:
          policy === 'reject'
            ? '최고 강도의 DMARC 정책(p=reject)이 적용되어 위조 메일을 즉시 거부합니다.'
            : 'DMARC 격리 정책(p=quarantine)이 적용되어 위조 메일을 스팸함으로 격리합니다.',
        remediation: 'DMARC 인증 정책이 효과적으로 구성되어 있습니다.',
        snippets: dmarcGuide.snippets,
      });
    } else if (policy === 'none') {
      items.push({
        id: 'dns-dmarc',
        name: 'DMARC 레코드 (도메인 인증)',
        status: 'warn',
        currentValue: dmarc,
        summary: 'DMARC가 모니터링 전용(p=none)으로만 설정되어 있어 실제 위조 메일 차단/격리는 수행되지 않습니다.',
        remediation: dmarcGuide.remediation,
        snippets: dmarcGuide.snippets,
      });
    } else {
      items.push({
        id: 'dns-dmarc',
        name: 'DMARC 레코드 (도메인 인증)',
        status: 'warn',
        currentValue: dmarc,
        summary: 'DMARC 레코드에서 유효한 정책(p=reject 또는 p=quarantine)을 확인할 수 없습니다.',
        remediation: dmarcGuide.remediation,
        snippets: dmarcGuide.snippets,
      });
    }
  }

  // 5. CAA
  const caaGuide = getGuide('dns-caa');
  const caaPool = caaHostRes.length > 0 ? caaHostRes : caaApexRes;
  const caaValues = caaPool.map((r) => r.data.trim());
  if (caaValues.length > 0) {
    items.push({
      id: 'dns-caa',
      name: 'CAA 레코드 (인증서 발급 제한)',
      status: 'pass',
      currentValue: caaValues.slice(0, 4).join(' | '),
      summary: '지정된 인증기관(CA)만 도메인 인증서를 발급할 수 있도록 CAA 레코드로 제한하고 있습니다.',
      remediation: 'CAA 레코드가 안전하게 설정되어 있습니다.',
      snippets: caaGuide.snippets,
    });
  } else {
    items.push({
      id: 'dns-caa',
      name: 'CAA 레코드 (인증서 발급 제한)',
      status: 'warn',
      currentValue: null,
      summary: 'CAA 레코드가 없어 전 세계 모든 공인 CA에서 해당 도메인의 인증서를 발급할 수 있는 상태입니다.',
      remediation: caaGuide.remediation,
      snippets: caaGuide.snippets,
    });
  }

  return {
    id: 'dns',
    name: 'DNS 및 이메일 위조 방지',
    description: 'Cloudflare DoH를 통해 A/AAAA, MX, SPF, DMARC, CAA 공개 레코드를 점검합니다.',
    items,
  };
}
