import {
  SignJWT,
  calculateJwkThumbprint,
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  type JWK,
  type JWTPayload,
} from "jose";
import { ConfigError } from "../errors.js";

export type SigningAlg = "ES256" | "RS256" | "EdDSA";

const PRIVATE_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"] as const;

function defaultAlg(jwk: JWK): SigningAlg {
  if (jwk.kty === "EC" && jwk.crv === "P-256") return "ES256";
  if (jwk.kty === "RSA") return "RS256";
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return "EdDSA";
  throw new ConfigError(`signing key type ${jwk.kty}/${jwk.crv ?? ""} is not supported (use EC P-256, RSA or Ed25519)`);
}

function publicPart(jwk: JWK): JWK {
  const pub: JWK = { ...jwk };
  for (const f of PRIVATE_FIELDS) delete (pub as Record<string, unknown>)[f];
  delete pub.key_ops;
  delete pub.ext;
  return pub;
}

interface LoadedKey {
  kid: string;
  alg: SigningAlg;
  privateKey?: CryptoKey | Uint8Array;
  publicJwk: JWK;
}

async function loadOne(jwk: JWK, needPrivate: boolean, what: string): Promise<LoadedKey> {
  if (typeof jwk !== "object" || !jwk?.kty) throw new ConfigError(`${what} must be a JWK object`);
  if (jwk.kty === "oct") throw new ConfigError(`${what}: shared-secret (oct) keys are not allowed; use EC P-256, RSA or Ed25519`);
  const alg = (jwk.alg as SigningAlg | undefined) ?? defaultAlg(jwk);
  if (!["ES256", "RS256", "EdDSA"].includes(alg)) throw new ConfigError(`${what}: alg ${alg} is not supported`);
  if (jwk.kty === "RSA" && jwk.n && Math.ceil((jwk.n.length * 6) / 8) < 256)
    throw new ConfigError(`${what}: RSA keys must be at least 2048 bits`);
  const pubOnly = publicPart(jwk);
  const kid = jwk.kid ?? (await calculateJwkThumbprint(pubOnly));
  const publicJwk: JWK = { ...pubOnly, kid, alg, use: "sig" };
  let privateKey: CryptoKey | Uint8Array | undefined;
  if (needPrivate) {
    if (!jwk.d) throw new ConfigError(`${what} must include the private part ("d")`);
    privateKey = await importJWK({ ...jwk, alg }, alg);
  }
  return { kid, alg, privateKey, publicJwk };
}

export interface KeyRing {
  current: { kid: string; alg: SigningAlg };
  jwks: { keys: JWK[] };
  algorithms: SigningAlg[];
  sign(payload: JWTPayload, opts: { typ: string; expiresInSec: number; nowSec?: number }): Promise<string>;
  verify(token: string, opts: { issuer: string; typ: string; audience?: string; nowMs?: number }): Promise<JWTPayload>;
}

export async function loadKeyRing(signing: JWK, previous: JWK[] = []): Promise<KeyRing> {
  const current = await loadOne(signing, true, "keys.signing");
  const old = await Promise.all(previous.map((k, i) => loadOne(k, false, `keys.previous[${i}]`)));
  const all = [current, ...old];
  const kids = new Set<string>();
  for (const k of all) {
    if (kids.has(k.kid)) throw new ConfigError(`two keys share kid "${k.kid}"`);
    kids.add(k.kid);
  }
  const jwks = { keys: all.map((k) => k.publicJwk) };
  const localSet = createLocalJWKSet(jwks);
  const algorithms = [...new Set(all.map((k) => k.alg))];
  return {
    current: { kid: current.kid, alg: current.alg },
    jwks,
    algorithms,
    async sign(payload, { typ, expiresInSec, nowSec }) {
      const now = nowSec ?? Math.floor(Date.now() / 1000);
      return new SignJWT(payload)
        .setProtectedHeader({ alg: current.alg, kid: current.kid, typ })
        .setIssuedAt(now)
        .setExpirationTime(now + expiresInSec)
        .sign(current.privateKey!);
    },
    async verify(token, { issuer, typ, audience, nowMs }) {
      const { payload } = await jwtVerify(token, localSet, {
        issuer,
        typ,
        audience,
        algorithms,
        ...(nowMs !== undefined ? { currentDate: new Date(nowMs) } : {}),
      });
      return payload;
    },
  };
}

/** Makes a new signing key (private JWK with kid and alg). Store it as a secret. */
export async function generateSigningKey(alg: SigningAlg = "ES256"): Promise<JWK> {
  const { privateKey } = await generateKeyPair(alg, { extractable: true, ...(alg === "EdDSA" ? { crv: "Ed25519" } : {}) });
  const jwk = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(publicPart(jwk));
  return { ...jwk, alg, kid, use: "sig" };
}
