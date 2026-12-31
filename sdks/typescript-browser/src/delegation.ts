import {
  base64urlEncode, jcsEncode, publicKeyThumbprintRaw, strUtf8, utf8Str, v2,
  type Bounds, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";
import { assemble, holderCompact, prepare, publicJwk, type SigningInput } from "./signing.js";
import {
  array, attempt, b64, bounds, bytes, closed, digest, equalBytes, grantDigest, int,
  members, number, obj, readSegment, require, scan, shape, str, string, unwrap, type Limits,
} from "./wire.js";

const PROFILE = "ba+cap-delegated";
const GRANT_FIELDS = ["aud", "cnf", "exp", "iat", "iss", "jti", "nbf", "operations", "v"];

/** The child always has zero remaining delegation depth. Its parent is an ordinary v2 grant. */
export interface Grant extends Omit<v2.GrantProducer, "keyId" | "holderThumbprint"> {
  readonly parentCompact: Uint8Array;
  readonly signerPublicKey: Uint8Array;
  readonly holderThumbprint: Uint8Array;
}

function operations(payload: ReadonlyMap<string, Tagged>): Map<string, readonly Tagged[]> {
  return new Map(array(payload.get("operations")).map((operation) => {
    const fields = members(operation);
    return [string(fields.get("name")), array(fields.get("selectors"))];
  }));
}

// The major-2 decoder validates each tuple. Attenuation compares complete typed tuple
// values, so rearranging members preserves identity and an int cannot replace a float.
function sameValue(left: Tagged, right: Tagged | undefined): boolean {
  switch (left.t) {
    case "null": return right?.t === left.t;
    case "bool": return right?.t === left.t && left.v === right.v;
    case "int": return right?.t === left.t && left.v === right.v;
    case "float": return right?.t === left.t && left.v === right.v;
    case "string": return right?.t === left.t && equalBytes(left.v, right.v);
    case "array": return right?.t === left.t && left.v.length === right.v.length &&
      left.v.every((value, index) => sameValue(value, right.v[index]));
    case "object": return right?.t === left.t && left.v.size === right.v.size &&
      [...left.v].every(([key, value]) => sameValue(value, right.v.get(key)));
  }
}

function contained(parent: ReadonlyMap<string, Tagged>, child: ReadonlyMap<string, Tagged>): void {
  const permitted = operations(parent);
  for (const [name, selectors] of operations(child)) {
    const required = permitted.get(name);
    require(required && required.every((selector) =>
      selectors.some((candidate) => sameValue(selector, candidate))));
  }
}

function ordinaryHeader(key: Uint8Array, b: Bounds): Uint8Array {
  return base64urlEncode(jcsEncode(obj({
    alg: str("EdDSA"), kid: str(b64(publicKeyThumbprintRaw(key))), typ: str("ba+cap"),
  }), b));
}

export function parseLink(compact: Uint8Array, b: Bounds) {
  const parsed = holderCompact(compact, PROFILE, b);
  closed(parsed.payload, [...GRANT_FIELDS, "ba_dlg", "ba_depth"]);
  require(number(parsed.payload.get("ba_depth")) === 0);
  const parentDigest = digest(parsed.payload.get("ba_dlg"), b, true);
  const grant = new Map(parsed.payload);
  grant.delete("ba_dlg");
  grant.delete("ba_depth");

  // Reuse the major-2 decoder on the inherited claims. Never verify this synthetic frame.
  const header = ordinaryHeader(parsed.publicKey, b);
  const payload = base64urlEncode(jcsEncode({ t: "object", v: grant }, b));
  const ordinary = strUtf8(utf8Str(header) + "." + utf8Str(payload) + "." + b64(parsed.signature));
  return { ...parsed, parentDigest, grant: unwrap(v2.decodeGrant(ordinary, b)) };
}

function checkLink(compact: Uint8Array, parent: Uint8Array, b: Bounds): void {
  const link = parseLink(compact, b);
  const source = unwrap(v2.decodeGrant(parent, b));
  require(equalBytes(link.parentDigest, grantDigest(parent, b)) &&
    equalBytes(publicKeyThumbprintRaw(link.publicKey), source.holderThumbprint) &&
    link.grant.issuer === source.issuer &&
    link.grant.notBefore >= source.notBefore && link.grant.expiresAt <= source.expiresAt &&
    link.grant.audiences.every((audience) => source.audiences.includes(audience)));
  const [, payload] = scan(parent, b);
  contained(members(readSegment(payload, b, false)), link.payload);
}

export function grantSigningInput(
  grant: Grant,
  limits?: Limits,
): Result<SigningInput<typeof PROFILE>> {
  return attempt(() => {
    shape(grant, ["parentCompact", "signerPublicKey", "issuer", "grantId", "audiences",
      "issuedAt", "notBefore", "expiresAt", "holderThumbprint", "operations"]);
    const b = bounds(limits);
    scan(grant.parentCompact, b);
    const parent = Uint8Array.from(grant.parentCompact);
    bytes(grant.signerPublicKey, 32);
    bytes(grant.holderThumbprint, 32);
    const key = Uint8Array.from(grant.signerPublicKey);
    const jwk = publicJwk(key, b);
    const thumbprint = publicKeyThumbprintRaw(key);
    const source = unwrap(v2.grantSigningInput({
      keyId: b64(thumbprint),
      issuer: grant.issuer,
      grantId: grant.grantId,
      audiences: grant.audiences,
      issuedAt: grant.issuedAt,
      notBefore: grant.notBefore,
      expiresAt: grant.expiresAt,
      holderThumbprint: b64(grant.holderThumbprint),
      operations: grant.operations,
    }, b));
    const payload = new Map(members(readSegment(source.payloadSegment, b)));
    payload.set("ba_dlg", str(b64(grantDigest(parent, b))));
    payload.set("ba_depth", int(0));
    return prepare(PROFILE, obj({ alg: str("EdDSA"), jwk, typ: str(PROFILE) }), {
      t: "object", v: payload,
    }, key, b, (compact) => checkLink(compact, parent, b));
  });
}

export function assembleCompact(input: SigningInput<typeof PROFILE>, signature: Uint8Array): Result<Uint8Array> {
  return attempt(() => assemble(PROFILE, input, signature));
}
