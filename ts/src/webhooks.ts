// Outbound webhook signing, Standard Webhooks with HMAC-SHA256 (SPEC section 14).
import { constantTimeEq, fromBase64, randomHex, toBase64, utf8 } from "./util.ts";

export const TOLERANCE_S = 300;

export const newSecret = (): string => "whsec_" + toBase64(crypto.getRandomValues(new Uint8Array(24)));
export const newId = (): string => "msg_" + randomHex(16);

async function mac(secret: string, id: string, timestamp: number | string, body: string | Uint8Array): Promise<string> {
  if (!secret.startsWith("whsec_")) throw new Error("secret must start with whsec_");
  const key = await crypto.subtle.importKey("raw", fromBase64(secret.slice(6)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const b = typeof body === "string" ? utf8(body) : body;
  const head = utf8(`${id}.${timestamp}.`);
  const msg = new Uint8Array(head.length + b.length);
  msg.set(head);
  msg.set(b, head.length);
  return toBase64(await crypto.subtle.sign("HMAC", key, msg));
}

export async function sign(secret: string, id: string, timestamp: number | string, body: string | Uint8Array): Promise<string> {
  return "v1," + (await mac(secret, id, timestamp, body));
}

export async function webhookHeaders(secret: string, id: string, timestamp: number, body: string | Uint8Array) {
  return {
    "webhook-id": id,
    "webhook-timestamp": String(timestamp),
    "webhook-signature": await sign(secret, id, timestamp, body),
  };
}

export async function verify(
  secret: string,
  id: string,
  timestamp: string,
  body: string | Uint8Array,
  signatureHeader: string,
  { now = Date.now() / 1000, toleranceS = TOLERANCE_S }: { now?: number; toleranceS?: number } = {},
): Promise<boolean> {
  if (!/^\d+$/.test(timestamp.trim())) return false;
  const ts = Number(timestamp);
  if (Math.abs(now - ts) > toleranceS) return false;
  let expected: string;
  try {
    expected = await mac(secret, id, timestamp.trim(), body);
  } catch {
    return false;
  }
  let ok = false;
  for (const part of signatureHeader.split(/\s+/)) {
    const i = part.indexOf(",");
    if (i > 0 && part.slice(0, i) === "v1" && constantTimeEq(part.slice(i + 1), expected)) ok = true;
  }
  return ok;
}
