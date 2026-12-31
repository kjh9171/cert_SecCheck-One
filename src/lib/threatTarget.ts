import type { ThreatTargetType } from '../types/security.ts';

/**
 * 악성 여부 검사 입력의 타입 판별 유틸.
 * - 서버(validators.ts)와 클라이언트(배지 표시) 모두에서 사용하므로
 *   zod/Node 의존성을 포함하지 않는 순수 모듈로 유지합니다.
 */

export const MD5_RE = /^[0-9a-fA-F]{32}$/;
export const SHA1_RE = /^[0-9a-fA-F]{40}$/;
export const SHA256_RE = /^[0-9a-fA-F]{64}$/;

export const IPV4_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export const IPV6_RE =
  /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:.*)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]+|::(ffff(:0{1,4})?:)?((25[0-5]|(2[0-4]|1\d|[1-9])?\d)(\.(25[0-5]|(2[0-4]|1\d|[1-9])?\d)){3}))$/;

export const DOMAIN_RE =
  /^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i;

const URL_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/\S+$/;

export function isHashLike(input: string): boolean {
  return MD5_RE.test(input) || SHA1_RE.test(input) || SHA256_RE.test(input);
}

export function isIpLike(input: string): boolean {
  return IPV4_RE.test(input) || IPV6_RE.test(input);
}

export function isDomainLike(input: string): boolean {
  return DOMAIN_RE.test(input);
}

/**
 * 입력 문자열의 타입을 엄격하게 판별합니다.
 * 판별 우선순위: hash → ip → url → domain
 */
export function detectThreatTargetType(rawInput: string): ThreatTargetType | null {
  const input = rawInput.trim();
  if (!input || input.length > 2048) return null;

  if (isHashLike(input)) return 'hash';
  if (isIpLike(input)) return 'ip';
  if (URL_RE.test(input)) {
    return /^https?:\/\//i.test(input) ? 'url' : null;
  }
  if (isDomainLike(input)) return 'domain';
  return null;
}

export const THREAT_TARGET_TYPE_LABELS: Record<ThreatTargetType, string> = {
  url: 'URL',
  domain: '도메인',
  ip: 'IP 주소',
  hash: '파일 해시',
};
