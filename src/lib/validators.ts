import { z } from 'zod';
import {
  SsrfBlockedError,
  assertHostnameNotPrivate,
  isBlockedIp,
  isIpLiteral,
  normalizeAndValidateUrl,
} from '../security/ssrf.ts';
import { detectThreatTargetType } from './threatTarget.ts';
import type { ThreatTargetType } from '../types/security.ts';

export { SsrfBlockedError };

/** 메일 원문 헤더 허용 최대 크기: 128KB */
export const MAX_EMAIL_HEADERS_BYTES = 128 * 1024;

/** 악성 여부 검사 원본 입력 최대 길이 */
export const MAX_THREAT_INPUT_LENGTH = 2048;

/* --------------------------------- zod 요청 스키마 --------------------------------- */

export const emailHeaderRequestSchema = z.object({
  rawHeaders: z.string({ error: '메일 원문 헤더를 입력해 주세요.' }),
});

export const threatScanRequestSchema = z.object({
  input: z.string({ error: '검사 대상을 입력해 주세요.' }),
});

export type EmailHeaderRequest = z.infer<typeof emailHeaderRequestSchema>;
export type ThreatScanRequest = z.infer<typeof threatScanRequestSchema>;

/* ------------------------------ 메일 헤더 입력 정리 ------------------------------ */

/**
 * 제어 문자 필터링: CR/LF/HTAB 외의 모든 제어 문자(0x00-0x1F, 0x7F)를 제거합니다.
 * XSS 방어를 위해 렌더링은 항상 React 텍스트 이스케이프를 거치며,
 * 본 함수는 입력 정제(바이트 제한 계산 일관성) 용도로 사용합니다.
 */
export function sanitizeEmailHeaderRaw(raw: string): string {
  // eslint-disable-next-line no-control-regex
  return raw.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

export function measureUtf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * 메일 원문 헤더 검증: 타입 → 제어 문자 정리 → 128KB 바이트 제한.
 * 초과 시 INVALID_INPUT(400) 대신 PAYLOAD_TOO_LARGE 코드로 매핑하기 위해
 * throw 대신 discriminated 결과를 반환합니다.
 */
export function validateEmailHeaderInput(
  parsed: EmailHeaderRequest
): { ok: true; rawHeaders: string } | { ok: false; reason: 'INVALID_INPUT' | 'PAYLOAD_TOO_LARGE' } {
  const sanitized = sanitizeEmailHeaderRaw(parsed.rawHeaders);
  const trimmed = sanitized.trim();
  if (!trimmed) {
    return { ok: false, reason: 'INVALID_INPUT' };
  }
  if (measureUtf8Bytes(trimmed) > MAX_EMAIL_HEADERS_BYTES) {
    return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };
  }
  return { ok: true, rawHeaders: trimmed };
}

/* ---------------------------- 악성 검사 입력 검증/판별 ---------------------------- */

export interface ValidatedThreatTarget {
  type: ThreatTargetType;
  /** VirusTotal에 전달할 정규화 값 */
  value: string;
}

/**
 * 입력을 엄격하게 판별하여 타입별 정규화 값을 반환합니다.
 * 판별 실패 시 INVALID_INPUT 예외를 던집니다.
 */
export function validateThreatTarget(rawInput: string): ValidatedThreatTarget {
  const input = rawInput.trim();
  if (!input || input.length > MAX_THREAT_INPUT_LENGTH) {
    throw new SsrfBlockedError(
      '검사 대상이 너무 길거나 비어 있습니다. URL/도메인/IP/파일 해시를 입력해 주세요.',
      'INVALID_INPUT'
    );
  }

  const type = detectThreatTargetType(input);
  if (!type) {
    throw new SsrfBlockedError(
      'URL(http/https), 도메인, IPv4/IPv6, MD5/SHA-1/SHA-256 해시 형식만 지원합니다.',
      'INVALID_INPUT'
    );
  }

  if (type === 'url') {
    // SSRF 1단계: 스킴/포트/ 자격증명/호스트 형식 검증
    const parsedUrl = normalizeAndValidateUrl(input);
    return { type, value: parsedUrl.toString() };
  }

  if (type === 'ip') {
    return { type, value: input.toLowerCase() };
  }

  if (type === 'domain') {
    return { type, value: input.toLowerCase().replace(/\.$/, '') };
  }

  // hash: 32/40/64 hex 정규식으로 이미 보장됨
  return { type, value: input.toLowerCase() };
}

/**
 * SSRF 2단계: 대상 호스트의 실제 해석 IP가 사설/루프백/링크로컬/메타데이터
 * 대역에 속하는지 확인합니다. (url/domain 타입에만 적용)
 * 차단 대상이면 SsrfBlockedError(SSRF_BLOCKED)를 던집니다.
 */
export async function assertPublicHost(target: ValidatedThreatTarget): Promise<void> {
  if (target.type === 'url') {
    const hostname = new URL(target.value).hostname;
    await assertHostnameNotPrivate(hostname);
    return;
  }

  if (target.type === 'domain') {
    if (isIpLiteral(target.value)) {
      if (isBlockedIp(target.value)) {
        throw new SsrfBlockedError(
          '내부망 또는 예약된 IP 주소는 검사할 수 없습니다.',
          'SSRF_BLOCKED'
        );
      }
      return;
    }
    await assertHostnameNotPrivate(target.value);
    return;
  }

  if (target.type === 'ip') {
    if (isBlockedIp(target.value)) {
      throw new SsrfBlockedError(
        '내부망(사설/루프백/링크로컬) 또는 클라우드 메타데이터 IP는 검사할 수 없습니다.',
        'SSRF_BLOCKED'
      );
    }
  }
}
