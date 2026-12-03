// Job isolation for cron ticks (SPEC section 8).
export interface JobResult {
  name: string;
  ok: boolean;
  value?: unknown;
  error?: string;
  durationS: number;
}

/** Run every job in order even if an earlier one throws. The tick itself never fails. */
export async function runJobs(jobs: Record<string, () => Promise<unknown>>): Promise<JobResult[]> {
  const results: JobResult[] = [];
  for (const [name, job] of Object.entries(jobs)) {
    const t0 = performance.now();
    try {
      const value = await job();
      results.push({ name, ok: true, value, durationS: (performance.now() - t0) / 1000 });
    } catch (e) {
      const err = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      results.push({ name, ok: false, error: err, durationS: (performance.now() - t0) / 1000 });
    }
  }
  return results;
}
