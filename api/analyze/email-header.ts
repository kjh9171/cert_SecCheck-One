import { createWorkerFunctionHandler } from '../../src/server/vercelFunction.ts';

// 메일 원문 헤더 분석: 원문 최대 128KB + JSON 인코딩 오버헤드를 고려한 본문 한도
export default createWorkerFunctionHandler({ maxBodyBytes: 300 * 1024 });
