// Customer passwords and session tokens (SPEC section 13). PBKDF2 via Web Crypto.
import { constantTimeEq, randomHex, sha256Hex, toHex, utf8 } from "./util.ts";

export const DEFAULT_ROUNDS = 100_000; // Workers Web Crypto caps PBKDF2 at 100k

async function derive(password: string, salt: string, rounds: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", utf8(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: utf8(salt), iterations: rounds }, key, 256);
  return toHex(bits);
}

export async function hashPassword(password: string, rounds = DEFAULT_ROUNDS, salt = randomHex(16)): Promise<string> {
  return `pbkdf2_sha256$${rounds}$${salt}$${await derive(password, salt, rounds)}`;
}

function parse(stored: string): { rounds: number; salt: string; digest: string } | null {
  const p = stored.split("$");
  if (p.length !== 4 || p[0] !== "pbkdf2_sha256" || !/^\d+$/.test(p[1])) return null;
  const rounds = Number(p[1]);
  return rounds > 0 ? { rounds, salt: p[2], digest: p[3] } : null;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const p = parse(stored);
  return p !== null && constantTimeEq(await derive(password, p.salt, p.rounds), p.digest);
}

export function needsRehash(stored: string, rounds = DEFAULT_ROUNDS): boolean {
  const p = parse(stored);
  return p === null || p.rounds < rounds;
}

/** 32 random bytes, hex. Store only `tokenHash(token)`. */
export const newToken = (): string => randomHex(32);

export const tokenHash = sha256Hex;
