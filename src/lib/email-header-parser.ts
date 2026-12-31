import type {
  AuthCheckResult,
  AuthMechanismResult,
  EmailHeaderAnalysisResult,
  KeyHeaderValue,
  ReceivedHop,
  SpoofRiskLevel,
} from '../types/security.ts';

/**
 * 순수 TypeScript RFC 5322 메일 헤더 파서.
 * 외부 파서 의존성 없이 헤더 언폴딩(unfolding), Received 홉 역순 파싱,
 * Authentication-Results 추출, 스푸핑 의심 규칙 평가를 수행합니다.
 *
 * 개인정보 비저장 원칙: 본 모듈은 전달된 문자열을 메모리에서만 분석하며
 * 어떤 영구 저장소에도 기록하지 않습니다.
 */

export class EmailHeaderParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EmailHeaderParseError';
  }
}

interface HeaderEntry {
  key: string;
  value: string;
}

/**
 * RFC 5322 헤더 언폴딩: 줄바꿈 뒤 공백(스페이스/탭)으로 이어진 연속 라인을
 * 앞 헤더 값에 병합합니다. (접힌 헤더, folded header)
 */
export function unfoldHeaders(raw: string): string {
  // CRLF/LF + 선행 공백 → 단일 스페이스로 병합
  return raw
    .replace(/\r\n[ \t]+/g, ' ')
    .replace(/\n[ \t]+/g, ' ')
    .replace(/\r(?!\n)/g, '\n');
}

/** 언폴딩된 텍스트를 { key, value } 엔트리 배열로 분리합니다. */
export function parseHeaderEntries(unfolded: string): HeaderEntry[] {
  const entries: HeaderEntry[] = [];
  for (const line of unfolded.split('\n')) {
    if (!line.trim()) continue;
    const match = /^([!-9;-~]+):[ \t]?(.*)$/.exec(line);
    if (!match) continue;
    entries.push({ key: match[1].toLowerCase(), value: match[2].trim() });
  }
  return entries;
}

/** 헤더 값에서 첫 번째 이메일 주소를 추출합니다. (From/Reply-To/Return-Path용) */
function extractEmailAddress(value: string): string | null {
  const bracketed = /<([^>]+)>/.exec(value);
  if (bracketed) {
    const addr = bracketed[1].trim();
    if (addr.includes('@')) return addr.toLowerCase();
  }
  const bare = value.trim();
  if (bare.includes('@') && !/\s/.test(bare)) return bare.toLowerCase();
  return null;
}

/** 이메일 주소에서 도메인 부분을 추출합니다. */
function extractDomain(email: string | null): string | null {
  if (!email) return null;
  const at = email.lastIndexOf('@');
  if (at < 0 || at === email.length - 1) return null;
  const domain = email.slice(at + 1).trim().toLowerCase().replace(/\.$/, '');
  return domain || null;
}

const IPV4_IN_BRACKETS = /\[IPv6:([^\]]+)\]/i;

/** Received 값에서 IP를 추출합니다. (대괄호 표기 우선, 없으면 평문 IPv4/IPv6) */
function extractHopIp(value: string): string | null {
  const v6Bracketed = IPV4_IN_BRACKETS.exec(value);
  if (v6Bracketed) return v6Bracketed[1].trim();

  const bracketed = /\[([^\]]*)\]/.exec(value);
  if (bracketed) {
    const inner = bracketed[1].trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(inner)) return inner;
    if (inner.includes(':') && /^[0-9a-f:.]+$/i.test(inner)) return inner;
  }

  const bareV4 = /(?:^|\s)((?:\d{1,3}\.){3}\d{1,3})(?=\s|$)/.exec(value);
  if (bareV4) return bareV4[1];

  const bareV6 = /(?:^|\s)((?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]+)(?=\s|$)/i.exec(value);
  if (bareV6) return bareV6[1];

  return null;
}

/** Received 값의 세미콜론 이후 부분에서 타임스탬프를 추출·정규화합니다. */
function extractHopTimestamp(value: string): { raw: string | null; ms: number | null } {
  const semi = value.lastIndexOf(';');
  const tail = semi >= 0 ? value.slice(semi + 1).trim() : '';
  if (!tail) return { raw: null, ms: null };

  const parsed = Date.parse(tail);
  if (Number.isNaN(parsed)) return { raw: tail, ms: null };
  return { raw: tail, ms: parsed };
}

/** 주석(소괄호) 내용을 제거한 값에서 from/by 호스트명을 추출합니다. */
function extractHopHosts(value: string): { from: string | null; by: string | null } {
  const withoutComments = value.replace(/\([^()]*\)/g, ' ');
  const from = /\bfrom\s+(\S+)/i.exec(withoutComments);
  const by = /\bby\s+(\S+)/i.exec(withoutComments);
  return {
    from: from ? from[1].replace(/[;,.]$/, '') : null,
    by: by ? by[1].replace(/[;,.]$/, '') : null,
  };
}

/**
 * Received 헤더들을 파싱해 "발신 서버 → 수신 서버" 순서(역순)로 정렬합니다.
 * Received 헤더가 0개여도 예외를 던지지 않고 빈 배열을 반환합니다.
 */
export function parseReceivedHops(receivedValues: string[]): ReceivedHop[] {
  const parsed: Array<Omit<ReceivedHop, 'hop' | 'delaySeconds'>> = [];

  for (const value of receivedValues) {
    if (!value.trim()) continue;
    const hosts = extractHopHosts(value);
    const timestamp = extractHopTimestamp(value);
    parsed.push({
      from: hosts.from,
      by: hosts.by,
      ip: extractHopIp(value),
      timestamp: timestamp.raw,
      timestampMs: timestamp.ms,
      raw: value,
    });
  }

  // 파일 상단의 Received가 가장 최신(수신 측) 헤더이므로,
  // 발신 → 수신 순서를 위해 역전 후 번호와 지연 시간을 부여합니다.
  const reversed = [...parsed].reverse();

  return reversed.map((hop, index) => {
    const previous = index > 0 ? reversed[index - 1] : null;
    let delaySeconds: number | null = null;
    if (previous && previous.timestampMs !== null && hop.timestampMs !== null) {
      const diffMs = hop.timestampMs - previous.timestampMs;
      delaySeconds = diffMs >= 0 ? Math.round(diffMs) / 1000 : null;
    }
    return { ...hop, hop: index + 1, delaySeconds };
  });
}

const AUTH_MECHANISM_RE = /\b(spf|dkim|dmarc)\s*=\s*([a-z-]+)/gi;

const KNOWN_AUTH_RESULTS: ReadonlySet<AuthMechanismResult> = new Set([
  'pass',
  'fail',
  'softfail',
  'neutral',
  'none',
]);

/**
 * Authentication-Results 헤더에서 spf/dkim/dmarc 판정과 사유를 추출합니다.
 * 동일 메커니즘이 여러 헤더에 존재하면 파일 상단(가장 최신) 것을 우선합니다.
 */
export function parseAuthenticationResults(values: string[]): AuthCheckResult[] {
  const found = new Map<AuthCheckResult['mechanism'], AuthCheckResult>();

  for (const value of values) {
    AUTH_MECHANISM_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = AUTH_MECHANISM_RE.exec(value)) !== null) {
      const mechanism = match[1].toLowerCase() as AuthCheckResult['mechanism'];
      if (found.has(mechanism)) continue;

      const rawResult = match[2].toLowerCase();
      const result: AuthMechanismResult = KNOWN_AUTH_RESULTS.has(rawResult as AuthMechanismResult)
        ? (rawResult as AuthMechanismResult)
        : 'unknown';

      // 판정 토큰 뒤의 보조 정보(예: header.d=..., smtp.mailfrom=...)를 사유로 수집
      const afterToken = value.slice(match.index + match[0].length);
      const detailSource = /^[\s(]*(header\.[a-z.]+=[^)\s]+|smtp\.[a-z.]+=[^)\s]+)/i.exec(afterToken);
      const detail = detailSource ? detailSource[1] : null;

      found.set(mechanism, { mechanism, result, detail });
    }
  }

  return ['spf', 'dkim', 'dmarc']
    .map((m) => found.get(m as AuthCheckResult['mechanism']))
    .filter((entry): entry is AuthCheckResult => Boolean(entry));
}

function formatAuthResultLabel(result: AuthMechanismResult | null): string {
  if (!result) return '없음';
  return result;
}

/**
 * 스푸핑 의심 규칙 및 위험도(LOW/MEDIUM/HIGH) 산출.
 *
 * HIGH:
 *  - dmarc=fail
 *  - spf=fail AND dkim이 pass가 아님
 *  - From/Return-Path 도메인 불일치 + 인증(spf/dkim/dmarc 중 최소 1개) 실패
 * MEDIUM:
 *  - spf/dkim/dmarc 중 fail/softfail 존재
 *  - From vs Return-Path 도메인 불일치
 *  - From vs Reply-To 도메인 불일치
 *  - Authentication-Results 헤더 부재(검증 불가)
 * LOW: 위 조건에 해당하지 않음
 */
export function assessSpoofingRisk(input: {
  fromDomain: string | null;
  returnPathDomain: string | null;
  replyToDomain: string | null;
  authResults: AuthCheckResult[];
  hasAuthResults: boolean;
}): { riskLevel: SpoofRiskLevel; reasons: string[]; warnings: string[] } {
  const { fromDomain, returnPathDomain, replyToDomain, authResults, hasAuthResults } = input;
  const reasons: string[] = [];
  const warnings: string[] = [];

  const byMechanism = new Map(authResults.map((a) => [a.mechanism, a.result]));
  const spf = byMechanism.get('spf') ?? null;
  const dkim = byMechanism.get('dkim') ?? null;
  const dmarc = byMechanism.get('dmarc') ?? null;

  const anyFailure = [spf, dkim, dmarc].some(
    (r) => r === 'fail' || r === 'softfail' || r === 'unknown'
  );
  const anyFail = [spf, dkim, dmarc].some((r) => r === 'fail');

  const fromReturnMismatch =
    fromDomain !== null && returnPathDomain !== null && fromDomain !== returnPathDomain;
  const fromReplyMismatch =
    fromDomain !== null && replyToDomain !== null && fromDomain !== replyToDomain;

  if (fromReturnMismatch) {
    reasons.push(`From 도메인(${fromDomain})과 Return-Path 도메인(${returnPathDomain}) 불일치`);
    warnings.push(
      `발신자(From) 도메인과 실제 송신 봉투(Return-Path) 도메인이 달라 스푸핑 의심 신호가 감지되었습니다. (From: ${fromDomain} / Return-Path: ${returnPathDomain})`
    );
  }
  if (fromReplyMismatch) {
    reasons.push(`From 도메인(${fromDomain})과 Reply-To 도메인(${replyToDomain}) 불일치`);
    warnings.push(
      `회신 주소(Reply-To)의 도메인이 발신자(From) 도메인과 달라 답변 탈취(회신 스푸핑) 공격 의심 신호가 감지되었습니다. (From: ${fromDomain} / Reply-To: ${replyToDomain})`
    );
  }
  if (dmarc === 'fail') {
    reasons.push('DMARC 검증 실패(dmarc=fail)');
    warnings.push('DMARC 정책 검증에 실패했습니다. 이 메일의 발신 진위성을 보장할 수 없습니다.');
  }
  if (spf === 'fail' && dkim !== 'pass') {
    reasons.push('SPF 검증 실패(spf=fail) 및 DKIM 미통과');
    warnings.push('SPF 검증에 실패했고 DKIM 서명도 통과하지 않아 발신 서버 위조 가능성이 높습니다.');
  } else if (spf === 'fail') {
    reasons.push('SPF 검증 실패(spf=fail)');
    warnings.push('SPF 검증에 실패했습니다. 허용되지 않은 서버에서 메일을 보냈을 수 있습니다.');
  }
  if (dkim === 'fail') {
    reasons.push('DKIM 서명 검증 실패(dkim=fail)');
    warnings.push('DKIM 서명 검증에 실패했습니다. 메시지가 전송 중 변조되었거나 서명이 위조되었습니다.');
  }
  if (spf === 'softfail' || dkim === 'softfail' || dmarc === 'softfail') {
    reasons.push('인증 결과 중 softfail 존재');
  }
  if (!hasAuthResults) {
    reasons.push('Authentication-Results 헤더 부재 (SPF/DKIM/DMARC 검증 결과 없음)');
    warnings.push(
      'Authentication-Results 헤더가 없어 SPF/DKIM/DMARC 결과를 확인할 수 없습니다. 메일 게이트웨이를 경유하지 않았거나 헤더가 제거되었을 수 있습니다.'
    );
  }

  const highRisk =
    dmarc === 'fail' ||
    (spf === 'fail' && dkim !== 'pass') ||
    (fromReturnMismatch && anyFailure);
  const mediumRisk = anyFailure || fromReturnMismatch || fromReplyMismatch || !hasAuthResults;

  if (highRisk) return { riskLevel: 'HIGH', reasons, warnings };
  if (mediumRisk) return { riskLevel: 'MEDIUM', reasons, warnings };
  return { riskLevel: 'LOW', reasons, warnings };
}

const KEY_HEADER_ORDER = [
  'from',
  'to',
  'cc',
  'subject',
  'date',
  'message-id',
  'return-path',
  'reply-to',
  'sender',
  'x-mailer',
  'x-originating-ip',
  'content-type',
] as const;

/**
 * 메일 원문 헤더 전문을 분석합니다.
 * @throws {EmailHeaderParseError} 헤더 형식이 전혀 파싱되지 않는 경우
 */
export function analyzeEmailHeaders(rawHeaders: string): EmailHeaderAnalysisResult {
  const unfolded = unfoldHeaders(rawHeaders);
  const entries = parseHeaderEntries(unfolded);

  if (entries.length === 0) {
    throw new EmailHeaderParseError(
      '헤더 형식을 인식할 수 없습니다. "Key: Value" 형태의 메일 원문 헤더를 붙여넣어 주세요.'
    );
  }

  const firstValue = (key: string): string | null => {
    const entry = entries.find((e) => e.key === key);
    return entry ? entry.value : null;
  };

  const receivedValues = entries.filter((e) => e.key === 'received').map((e) => e.value);
  const authValues = entries
    .filter((e) => e.key === 'authentication-results')
    .map((e) => e.value);

  const hops = parseReceivedHops(receivedValues);
  const authResults = parseAuthenticationResults(authValues);

  const fromEmail = extractEmailAddress(firstValue('from') ?? '');
  const returnPathEmail = extractEmailAddress(firstValue('return-path') ?? '');
  const replyToEmail = extractEmailAddress(firstValue('reply-to') ?? '');

  const fromDomain = extractDomain(fromEmail);
  const returnPathDomain = extractDomain(returnPathEmail);
  const replyToDomain = extractDomain(replyToEmail);

  const { riskLevel, reasons, warnings } = assessSpoofingRisk({
    fromDomain,
    returnPathDomain,
    replyToDomain,
    authResults,
    hasAuthResults: authValues.length > 0,
  });

  const keyHeaders: KeyHeaderValue[] = [];
  for (const key of KEY_HEADER_ORDER) {
    const value = firstValue(key);
    if (value !== null) keyHeaders.push({ key, value });
  }

  return {
    riskLevel,
    riskReasons: reasons,
    spoofingWarnings: warnings,
    authResults,
    hops,
    keyHeaders,
    fromDomain,
    returnPathDomain,
    replyToDomain,
    subject: firstValue('subject'),
    headerCount: entries.length,
    receivedCount: receivedValues.length,
  };
}

export function summarizeAuthResults(
  authResults: AuthCheckResult[]
): Record<'spf' | 'dkim' | 'dmarc', AuthMechanismResult | null> {
  const get = (m: 'spf' | 'dkim' | 'dmarc'): AuthMechanismResult | null =>
    authResults.find((a) => a.mechanism === m)?.result ?? null;
  return { spf: get('spf'), dkim: get('dkim'), dmarc: get('dmarc') };
}

export { formatAuthResultLabel };
