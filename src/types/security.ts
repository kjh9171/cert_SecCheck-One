import type { ScanResponse } from './scan.ts';

/** 기존 웹사이트 점검 API의 응답 계약(ScanResponse)을 별칭으로 재수출합니다. */
export type WebScanResult = ScanResponse;

/** 서버 API 공통 에러 코드 */
export type ApiErrorCode =
  | 'INVALID_INPUT'
  | 'SSRF_BLOCKED'
  | 'RATE_LIMITED'
  | 'UPSTREAM_ERROR'
  | 'UNAUTHORIZED_CHECK'
  | 'SCAN_FAILED'
  | 'PAYLOAD_TOO_LARGE';

export interface ApiErrorResponse {
  error: string;
  code: ApiErrorCode;
  retryAfterSeconds?: number;
}

/* ---------------------------------- 메일 원문 헤더 분석 ---------------------------------- */

/** SPF/DKIM/DMARC 판정 값 (미표준 값은 unknown으로 정규화) */
export type AuthMechanismResult =
  | 'pass'
  | 'fail'
  | 'softfail'
  | 'neutral'
  | 'none'
  | 'unknown';

export interface AuthCheckResult {
  mechanism: 'spf' | 'dkim' | 'dmarc';
  result: AuthMechanismResult;
  /** 판정 사유/보조 정보 (예: header.d=example.com, smtp.mailfrom=...) */
  detail: string | null;
}

/** Received 헤더 1건(홉). 역순 파싱 후 "발신 서버 → 수신 서버" 순서로 번호가 부여됩니다. */
export interface ReceivedHop {
  /** 1 = 가장 먼저(발신 측) 기록된 홉 */
  hop: number;
  /** from: 송신 서버 */
  from: string | null;
  /** by: 수신 서버 */
  by: string | null;
  /** 홉에서 관측된 IP (IPv4/IPv6) */
  ip: string | null;
  /** Received 헤더의 원본 타임스탬프 문자열 (파싱 실패 시 null) */
  timestamp: string | null;
  /** epoch ms (정규화 실패 시 null) */
  timestampMs: number | null;
  /** 직전 홉과의 지연 시간(초). 첫 홉이거나 날짜 파싱 실패 시 null */
  delaySeconds: number | null;
  raw: string;
}

export type SpoofRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export interface KeyHeaderValue {
  key: string;
  value: string;
}

export interface EmailHeaderAnalysisResult {
  riskLevel: SpoofRiskLevel;
  riskReasons: string[];
  /** 사용자에게 노출할 스푸핑 의심 경고 문구 */
  spoofingWarnings: string[];
  authResults: AuthCheckResult[];
  /** 발신 → 수신 순서로 정렬된 Received 홉 목록 */
  hops: ReceivedHop[];
  keyHeaders: KeyHeaderValue[];
  fromDomain: string | null;
  returnPathDomain: string | null;
  replyToDomain: string | null;
  subject: string | null;
  headerCount: number;
  receivedCount: number;
}

/* ------------------------------------ 악성 여부 검사 ------------------------------------ */

export type ThreatTargetType = 'url' | 'domain' | 'ip' | 'hash';

export type EngineVerdictResult =
  | 'malicious'
  | 'suspicious'
  | 'harmless'
  | 'undetected'
  | 'timeout'
  | 'other';

export interface EngineVerdict {
  /** 엔진 이름 (예: Kaspersky, ESET-NOD32) */
  engine: string;
  result: EngineVerdictResult;
  /** 엔진이 반환한 원본 판정 문자열 (예: malicious, undetected, timeout, type-unsupported) */
  category: string | null;
  /** 엔진 탐지명 (예: Virus:DOS/EICAR_Test_File, 미탐지 시 null) */
  detection: string | null;
}

export interface ThreatStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  /** 분석에 참여한 엔진 수 */
  total: number;
}

export type ThreatScanMode = 'live' | 'mock';

export interface ThreatScanResult {
  mode: ThreatScanMode;
  /** VirusTotal에 분석 이력이 존재하는지 */
  found: boolean;
  targetType: ThreatTargetType;
  /** 검사에 사용한 정규화된 대상 값 */
  target: string;
  /** 미등록(404) 또는 mock 모드 설명 문구 */
  message: string | null;
  stats: ThreatStats | null;
  engines: EngineVerdict[];
  /** 서버 메모리 캐시(TTL 5분) HIT 여부 */
  cached: boolean;
  analyzedAt: string;
}
