import { createWorkerFunctionHandler } from '../../src/server/vercelFunction.ts';

// 악성 여부 검사: 입력은 짧은 문자열이므로 16KB 한도 유지
export default createWorkerFunctionHandler({ maxBodyBytes: 16 * 1024 });
