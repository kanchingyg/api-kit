// Upstream fetch with per-attempt timeout and retries (SPEC section 7). Ingest only.
export const DEFAULT_ATTEMPTS = 4;
export const DEFAULT_DELAYS_S = [0.25, 0.75, 1.5];
export const OFFICIAL_TIMEOUT_S = 8;
export const MARKET_TIMEOUT_S = 5;

export class FetchError extends Error {}

export const userAgent = (product: string, version: string, url: string): string => `${product}-bot/${version} (+${url})`;

/** Delay after the 0-based failed `attempt`. The last delay repeats; no delays means none. */
export const delayAfterAttempt = (delaysS: readonly number[], attempt: number): number =>
  delaysS.length ? delaysS[Math.min(attempt, delaysS.length - 1)] : 0;

/** Default single attempt: GET text, status >= 400 is a failure. The signal enforces the timeout. */
export async function fetchText(url: string, signal?: AbortSignal, init: RequestInit = {}): Promise<string> {
  const res = await fetch(url, { ...init, signal });
  if (res.status >= 400) throw new FetchError(`upstream status ${res.status}`);
  return res.text();
}

export interface RetryOptions {
  attempts?: number;
  delaysS?: readonly number[];
  timeoutS?: number | null;
  sleep?: (seconds: number) => Promise<void>;
}

/** Network errors, timeouts and empty or whitespace-only bodies are retried, then thrown. */
export async function fetchWithRetries(
  fetchOnce: (url: string, signal: AbortSignal) => Promise<string>,
  url: string,
  { attempts = DEFAULT_ATTEMPTS, delaysS = DEFAULT_DELAYS_S, timeoutS = OFFICIAL_TIMEOUT_S, sleep }: RetryOptions = {},
): Promise<string> {
  if (attempts < 1) throw new RangeError("attempts must be >= 1");
  const wait = sleep ?? ((s: number) => new Promise<void>((r) => setTimeout(r, s * 1000)));
  let last: unknown;
  for (let i = 0; i < attempts; i++) {
    const ctl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const attempt = fetchOnce(url, ctl.signal);
      const text = timeoutS
        ? await Promise.race([
            attempt,
            new Promise<never>((_, reject) => {
              timer = setTimeout(() => {
                ctl.abort();
                reject(new FetchError(`timeout after ${timeoutS}s`));
              }, timeoutS * 1000);
            }),
          ])
        : await attempt;
      if (!text || !text.trim()) throw new FetchError("empty body");
      return text;
    } catch (e) {
      last = e;
      const delay = i + 1 < attempts ? delayAfterAttempt(delaysS, i) : 0;
      if (delay > 0) await wait(delay);
    } finally {
      clearTimeout(timer);
    }
  }
  throw last;
}
