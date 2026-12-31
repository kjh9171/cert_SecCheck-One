export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

export interface WorkersRateLimitBinding {
  limit: (options: { key: string }) => Promise<{ success: boolean }>;
}

interface BucketEntry {
  timestamps: number[];
}

const WINDOW_MS = 60_000;
const DEFAULT_MAX_REQUESTS_PER_WINDOW = 5;

const memoryBuckets = new Map<string, BucketEntry>();

function pruneMemoryBuckets(now: number): void {
  if (memoryBuckets.size < 500) return;
  for (const [key, entry] of memoryBuckets.entries()) {
    const valid = entry.timestamps.filter((ts) => now - ts < WINDOW_MS);
    if (valid.length === 0) {
      memoryBuckets.delete(key);
    } else {
      entry.timestamps = valid;
    }
  }
}

export function extractClientIp(headers: {
  get: (name: string) => string | null | undefined;
}): string {
  const cfIp = headers.get('cf-connecting-ip')?.trim();
  if (cfIp) return cfIp;

  const forwarded = headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }

  const realIp = headers.get('x-real-ip')?.trim();
  if (realIp) return realIp;

  return '127.0.0.1';
}

export async function hashClientKey(ip: string, scope = 'scan'): Promise<string> {
  try {
    const encoded = new TextEncoder().encode(`seccheck:${scope}:${ip}`);
    const digest = await crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return ip;
  }
}

export async function checkRateLimit(
  clientIp: string,
  binding?: WorkersRateLimitBinding,
  maxPerWindow: number = DEFAULT_MAX_REQUESTS_PER_WINDOW,
  scope = 'scan'
): Promise<RateLimitDecision> {
  const key = await hashClientKey(clientIp, scope);
  const now = Date.now();

  if (binding) {
    const result = await binding.limit({ key });
    if (!result.success) {
      return {
        allowed: false,
        limit: maxPerWindow,
        remaining: 0,
        retryAfterSeconds: 60,
      };
    }
    return {
      allowed: true,
      limit: maxPerWindow,
      remaining: 1,
      retryAfterSeconds: 0,
    };
  }

  pruneMemoryBuckets(now);

  const entry = memoryBuckets.get(key) ?? { timestamps: [] };
  entry.timestamps = entry.timestamps.filter((ts) => now - ts < WINDOW_MS);

  if (entry.timestamps.length >= maxPerWindow) {
    const oldest = entry.timestamps[0] ?? now;
    const retryAfterMs = Math.max(1000, WINDOW_MS - (now - oldest));
    memoryBuckets.set(key, entry);
    return {
      allowed: false,
      limit: maxPerWindow,
      remaining: 0,
      retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
    };
  }

  entry.timestamps.push(now);
  memoryBuckets.set(key, entry);

  return {
    allowed: true,
    limit: maxPerWindow,
    remaining: Math.max(0, maxPerWindow - entry.timestamps.length),
    retryAfterSeconds: 0,
  };
}
