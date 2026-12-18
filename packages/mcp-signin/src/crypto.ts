/**
 * Small crypto helpers on Web Crypto (Node 20+, Bun, Deno, Workers).
 */

const subtle = () => {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("mcp-signin needs Web Crypto (globalThis.crypto.subtle)");
  return c.subtle;
};

const enc = new TextEncoder();

export function base64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** 256-bit random value, base64url (43 characters). */
export function randomToken(bytes = 32): string {
  const b = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(b);
  return base64url(b);
}

export async function sha256(input: string): Promise<string> {
  const d = await subtle().digest("SHA-256", enc.encode(input));
  return base64url(new Uint8Array(d));
}

/** Compares two strings without leaking where they differ. */
export function constantTimeEqual(a: string, b: string): boolean {
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  let diff = ab.length ^ bb.length;
  const n = Math.max(ab.length, bb.length);
  for (let i = 0; i < n; i++) diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  return diff === 0;
}

/** RFC 7636 code_verifier: 43–128 characters of [A-Z a-z 0-9 - . _ ~]. */
export const VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
/** An S256 code_challenge is a base64url SHA-256: exactly 43 characters. */
export const S256_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

export async function verifyPkce(verifier: string, challenge: string): Promise<boolean> {
  if (!VERIFIER_RE.test(verifier)) return false;
  return constantTimeEqual(await sha256(verifier), challenge);
}

async function successorKey(oldToken: string): Promise<CryptoKey> {
  const raw = await subtle().digest("SHA-256", enc.encode(`mcp-signin:successor:${oldToken}`));
  return subtle().importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** Encrypts the successor refresh token so only the holder of the old token can read it back. */
export async function sealSuccessor(oldToken: string, successor: string): Promise<string> {
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const ct = await subtle().encrypt({ name: "AES-GCM", iv }, await successorKey(oldToken), enc.encode(successor));
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv);
  out.set(new Uint8Array(ct), 12);
  return base64url(out);
}

export async function openSuccessor(oldToken: string, sealed: string): Promise<string | null> {
  try {
    const all = fromBase64url(sealed);
    const pt = await subtle().decrypt({ name: "AES-GCM", iv: all.slice(0, 12) }, await successorKey(oldToken), all.slice(12));
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}
