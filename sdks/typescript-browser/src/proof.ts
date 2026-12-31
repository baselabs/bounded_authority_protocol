import { v2, type Bounds, type Tagged } from "@bounded-authority-protocol/verifier";
import { validateArguments } from "./request.js";
import { holderCompact, prepare, publicJwk, type SigningInput } from "./signing.js";
import {
  b64, bytes, closed, digest, grantDigest, identifier, int, integer, limit, number, obj,
  operation, require, str, string, text, unwrap,
} from "./wire.js";

export const ARTIFACT_TYPE = "ba+artifact-proof";
export const ANSWER_TYPE = "ba+permission-answer-proof";
export const APPROVE_OPERATION = "ba.acp.permission.approve";

export interface ProofFields {
  readonly holderPublicKey: Uint8Array;
  readonly grantCompact: Uint8Array;
  readonly proofId: string;
  readonly invocationId: string;
  readonly issuedAt: number;
  /** Null for unchallenged mode, or the exact host-supplied challenge. */
  readonly nonce: string | null;
}

export const proofFields = [
  "holderPublicKey", "grantCompact", "proofId", "invocationId", "issuedAt", "nonce",
] as const;
const commonClaims = ["v", "jti", "iat", "ba_inv", "ba_op", "ath", "ba_req"];
const artifactClaims = ["ba_art", "ba_art_f"];
type Profile = typeof ARTIFACT_TYPE | typeof ANSWER_TYPE;

function invocation(value: unknown): void {
  require(typeof value === "string" && value.length === 36 &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value));
}

// Both producers emit canonical JCS. The detached-artifact verifier also accepts non-JCS JSON.
export function parseProof(compact: Uint8Array, profile: Profile, b: Bounds) {
  const artifact = profile === ARTIFACT_TYPE;
  const parsed = holderCompact(compact, profile, b, !artifact);
  const p = parsed.payload;
  const keys = artifact ? [...commonClaims, ...artifactClaims] : commonClaims;
  closed(p, p.has("nonce") ? [...keys, "nonce"] : keys);
  require(number(p.get("v")) === 2);
  identifier(string(p.get("jti")), b);
  integer(number(p.get("iat")), limit(b, "integer_magnitude"));
  invocation(string(p.get("ba_inv")));
  const op = string(p.get("ba_op"));
  operation(op, b);
  digest(p.get("ath"), b, !artifact);
  digest(p.get("ba_req"), b, !artifact);
  if (p.has("nonce")) text(string(p.get("nonce")), limit(b, "nonce_bytes"));
  if (artifact) {
    digest(p.get("ba_art"), b, true);
    operation(string(p.get("ba_art_f")), b);
  } else {
    require(op === APPROVE_OPERATION);
  }
  return parsed;
}

export function prepareProof<P extends Profile>(
  profile: P,
  proof: ProofFields,
  op: string,
  args: Tagged,
  extra: Readonly<Record<string, Tagged>>,
  b: Bounds,
): SigningInput<P> {
  bytes(proof.holderPublicKey, 32);
  const key = Uint8Array.from(proof.holderPublicKey);
  const jwk = publicJwk(key, b);
  identifier(proof.proofId, b);
  invocation(proof.invocationId);
  integer(proof.issuedAt, limit(b, "integer_magnitude"));
  if (proof.nonce !== null) text(proof.nonce, limit(b, "nonce_bytes"));
  unwrap(v2.decodeGrant(proof.grantCompact, b));
  const grantHash = grantDigest(proof.grantCompact, b);
  validateArguments(args, b);
  const requestHash = unwrap(v2.requestDigest(op, args, b));

  return prepare(profile, obj({ alg: str("EdDSA"), jwk, typ: str(profile) }), obj({
    v: int(2), jti: str(proof.proofId), iat: int(proof.issuedAt), ba_inv: str(proof.invocationId),
    ba_op: str(op), ath: str(b64(grantHash)), ba_req: str(b64(requestHash)),
    ...extra, ...(proof.nonce === null ? {} : { nonce: str(proof.nonce) }),
  }), key, b, (compact) => { parseProof(compact, profile, b); });
}
