import {
  jwkEncodePublic, sha256, verifyStrict, type Bounds, type Result,
} from "@bounded-authority-protocol/verifier";
import {
  attempt, bounds, bytes, closed, digest, equalBytes, grantDigest as hashGrant, identifier,
  integer, keyId, limit, number, readCompact, redacted, redactedFields, require, shape, string, type Limits,
} from "./wire.js";

interface Claims {
  readonly version: 1;
  readonly attestorKeyId: string;
  readonly jti: string;
  readonly iss: string;
  readonly aud: string;
  readonly budget: string;
  readonly grantDigest: Uint8Array;
  readonly unit: string;
  readonly allot: number;
  readonly seq: number;
  readonly windowStart: number;
  readonly windowEnd: number;
  readonly iat: number;
  readonly nbf: number;
  readonly exp: number;
}

export interface DecodedBudgetWindow extends Claims {
  readonly verification: "not_evaluated";
}

export interface BudgetWindowFacts extends Claims {
  readonly attestorKeyFingerprint: Uint8Array;
  readonly digest: Uint8Array;
  readonly verification: "signature_and_window";
  readonly trust: "not_evaluated";
}

export interface HistoricalPublicKey {
  readonly keyId: string;
  readonly publicKey: Uint8Array;
  readonly validFrom: number;
  /** Null means the upper endpoint is unbounded. */
  readonly validBefore: number | null;
}

export interface ExpectedBudgetWindow {
  readonly attestor: HistoricalPublicKey;
  readonly issuer: string;
  readonly audience: string;
  readonly budget: string;
  readonly grantDigest: Uint8Array;
  readonly unit: string;
  readonly minSeq: number;
  readonly maxAge: number;
  readonly now: number;
  readonly bounds?: Limits;
}

export type Headroom = { readonly ok: true; readonly value: number } |
  { readonly ok: false; readonly error: "exceeded" };

const identities = ["jti", "iss", "aud", "budget", "unit"] as const;
const magnitudes = ["allot", "seq", "windowStart", "windowEnd", "iat", "nbf", "exp"] as const;
const factFields = ["version", "attestorKeyId", "grantDigest", ...identities, ...magnitudes,
  "attestorKeyFingerprint", "digest", "verification", "trust"];
const expectedFields = ["attestor", "issuer", "audience", "budget", "grantDigest", "unit",
  "minSeq", "maxAge", "now"];
function magnitude(value: unknown, b: Bounds): asserts value is number {
  integer(value, limit(b, "integer_magnitude"));
  require(value >= 0);
}

function validateClaims(c: Claims, b: Bounds): void {
  require(c.version === 1);
  keyId(c.attestorKeyId, b);
  for (const name of identities) identifier(c[name], b);
  for (const name of magnitudes) magnitude(c[name], b);
  bytes(c.grantDigest, 32);
  require(c.seq >= 1 && c.windowStart <= c.nbf && c.nbf < c.exp &&
    c.exp <= c.windowEnd && c.iat <= c.nbf);
}

function parse(compact: Uint8Array, b: Bounds) {
  require(compact instanceof Uint8Array && compact.length <= limit(b, "anchor_bytes"));
  const { header, payload, message, signature } = readCompact(compact, b);
  closed(header, ["alg", "kid", "typ"]);
  require(string(header.get("alg")) === "EdDSA" && string(header.get("typ")) === "ba+budget-window");
  closed(payload, ["v", ...identities, "grant_digest", "allot", "seq", "window_start",
    "window_end", "iat", "nbf", "exp"]);
  require(number(payload.get("v")) === 1);
  const claims: Claims = {
    version: 1,
    attestorKeyId: string(header.get("kid")),
    jti: string(payload.get("jti")),
    iss: string(payload.get("iss")),
    aud: string(payload.get("aud")),
    budget: string(payload.get("budget")),
    grantDigest: digest(payload.get("grant_digest"), b),
    unit: string(payload.get("unit")),
    allot: number(payload.get("allot")),
    seq: number(payload.get("seq")),
    windowStart: number(payload.get("window_start")),
    windowEnd: number(payload.get("window_end")),
    iat: number(payload.get("iat")),
    nbf: number(payload.get("nbf")),
    exp: number(payload.get("exp")),
  };
  validateClaims(claims, b);
  return { claims, message, signature };
}

export function decodeAttestation(compact: Uint8Array, limits?: Limits): Result<DecodedBudgetWindow> {
  return attempt(() => {
    const { claims } = parse(compact, bounds(limits));
    return redacted({ ...claims, verification: "not_evaluated" } as const, "BudgetWindow.Decoded");
  });
}

export function verifyAttestation(
  compact: Uint8Array,
  expected: ExpectedBudgetWindow,
): Result<BudgetWindowFacts> {
  return attempt(() => {
    shape(expected, Object.hasOwn(expected, "bounds") ? [...expectedFields, "bounds"] : expectedFields);
    const b = bounds(expected.bounds);
    const key = expected.attestor;
    shape(key, ["keyId", "publicKey", "validFrom", "validBefore"]);
    keyId(key.keyId, b);
    bytes(key.publicKey, 32);
    integer(key.validFrom, limit(b, "integer_magnitude"));
    if (key.validBefore !== null) {
      integer(key.validBefore, limit(b, "integer_magnitude"));
      require(key.validBefore > key.validFrom);
    }
    identifier(expected.issuer, b);
    identifier(expected.audience, b);
    identifier(expected.budget, b);
    identifier(expected.unit, b);
    bytes(expected.grantDigest, 32);
    magnitude(expected.minSeq, b);
    magnitude(expected.maxAge, b);
    magnitude(expected.now, b);
    const { claims: c, message, signature } = parse(compact, b);
    require(c.attestorKeyId === key.keyId && c.iss === expected.issuer &&
      c.aud === expected.audience && c.budget === expected.budget && c.unit === expected.unit &&
      equalBytes(c.grantDigest, expected.grantDigest));
    require(c.iat >= key.validFrom && c.nbf >= key.validFrom &&
      (key.validBefore === null || c.exp <= key.validBefore));
    require(c.nbf <= expected.now && expected.now < c.exp &&
      expected.now - c.iat <= expected.maxAge && c.seq >= expected.minSeq);
    const publicKey = Uint8Array.from(key.publicKey);
    require(verifyStrict(message, signature, publicKey));
    const attestorKeyFingerprint = sha256(jwkEncodePublic(publicKey, b));
    return redacted({
      ...c, attestorKeyFingerprint, digest: sha256(compact),
      verification: "signature_and_window", trust: "not_evaluated",
    } as const, "BudgetWindow.Facts");
  });
}

export function allotmentHeadroom(facts: BudgetWindowFacts, draw: number): Headroom {
  try {
    // Verified values carry a rendering prototype; plain complete facts are also valid input.
    const value = redactedFields(facts);
    shape(value, factFields);
    require(value.verification === "signature_and_window" && value.trust === "not_evaluated");
    bytes(value.attestorKeyFingerprint, 32);
    bytes(value.digest, 32);
    validateClaims(value, bounds());
    integer(draw, value.allot);
    require(draw >= 0);
    return { ok: true, value: value.allot - draw };
  } catch {
    return { ok: false, error: "exceeded" };
  }
}

export function grantDigest(compact: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => hashGrant(compact, bounds(limits)));
}

export function attestationDigest(compact: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    parse(compact, bounds(limits));
    return sha256(compact);
  });
}
