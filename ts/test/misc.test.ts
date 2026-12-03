import { expect, test } from "bun:test";
import { FetchError, fetchWithRetries } from "../src/fetch.ts";
import { runJobs } from "../src/jobs.ts";

test("fetch retries failures and empty bodies with the delay schedule", async () => {
  const calls: string[] = [];
  const slept: number[] = [];
  const once = async (url: string) => {
    calls.push(url);
    if (calls.length === 1) throw new TypeError("reset");
    if (calls.length === 2) return "  \n";
    return "ok";
  };
  expect(await fetchWithRetries(once, "u", { sleep: async (s) => void slept.push(s) })).toBe("ok");
  expect([calls.length, slept]).toEqual([3, [0.25, 0.75]]);
});

test("fetch throws the last error after the last attempt, without a trailing sleep", async () => {
  const slept: number[] = [];
  await expect(fetchWithRetries(async () => "", "u", { attempts: 2, sleep: async (s) => void slept.push(s) })).rejects.toBeInstanceOf(FetchError);
  expect(slept).toEqual([0.25]);
});

test("each attempt has its own timeout and abort signal", async () => {
  let aborted = 0;
  const hang = (_: string, signal: AbortSignal) =>
    new Promise<string>(() => signal.addEventListener("abort", () => aborted++));
  await expect(fetchWithRetries(hang, "u", { attempts: 2, timeoutS: 0.01, sleep: async () => {} })).rejects.toThrow("timeout");
  expect(aborted).toBe(2);
});

test("jobs are isolated", async () => {
  const res = await runJobs({ a: async () => { throw new Error("x"); }, b: async () => 7 });
  expect(res.map((r) => [r.name, r.ok])).toEqual([["a", false], ["b", true]]);
  expect([res[0].error, res[1].value]).toEqual(["Error: x", 7]);
});
