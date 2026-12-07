export interface TimeoutSignal {
  signal: AbortSignal;
  cleanup: () => void;
}

/**
 * 외부 요청용 타임아웃 시그널을 생성합니다.
 * - 항상 AbortSignal.timeout(timeoutMs)를 사용합니다.
 * - 부모 시그널(마스터 9.5초 예산 등)이 있으면 AbortSignal.any로 합성합니다.
 * - AbortSignal.any가 없는 런타임에서는 수동 AbortController로 폴백합니다.
 */
export function createTimeoutSignal(timeoutMs: number, parentSignal?: AbortSignal): TimeoutSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);

  if (!parentSignal) {
    return { signal: timeoutSignal, cleanup: () => {} };
  }

  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([parentSignal, timeoutSignal]), cleanup: () => {} };
  }

  const controller = new AbortController();
  const abort = () => controller.abort();

  if (parentSignal.aborted) {
    controller.abort();
  } else {
    parentSignal.addEventListener('abort', abort, { once: true });
  }
  const timer = setTimeout(abort, timeoutMs);

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      parentSignal.removeEventListener('abort', abort);
    },
  };
}
