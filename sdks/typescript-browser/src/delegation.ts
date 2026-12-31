// SPDX-License-Identifier: Apache-2.0

import {
  base64urlDecode, base64urlEncode, delegation as verifier, jsonDecode, publicKeyThumbprintRaw,
  utf8Str, v2, type Bounds, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";
import { assemble, captureKey, prepare, type SigningInput } from "./signing.js";
import { attempt, bounds, limit, require, shape, unwrap, type Limits } from "./wire.js";

const PROFILE = "ba+cap-delegated";

/** The child always has zero remaining delegation depth. Its parent is an ordinary v2 grant. */
export interface Grant extends Omit<v2.GrantProducer, "keyId" | "holderThumbprint"> {
  readonly parentCompact: Uint8Array;
  readonly signerPublicKey: Uint8Array;
  readonly holderThumbprint: Uint8Array;
}

// The verifier exposes decoded claims but no public pre-signing attenuation check or raw
// selector tuples. The complete tuples matter, including inert fields of an "all" selector.
function operations(payloadSegment: Uint8Array, b: Bounds): Map<string, readonly Tagged[]> {
  const payload = jsonDecode(base64urlDecode(payloadSegment, limit(b, "decoded_segment_bytes")), b);
  require(payload.t === "object");
  const operations = payload.v.get("operations");
  require(operations?.t === "array");
  return new Map(operations.v.map((entry) => {
    require(entry.t === "object");
    const name = entry.v.get("name"), selectors = entry.v.get("selectors");
    require(name?.t === "string" && selectors?.t === "array");
    return [utf8Str(name.v), selectors.v];
  }));
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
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

export function grantSigningInput(grant: Grant, limits?: Limits): Result<SigningInput<typeof PROFILE>> {
  return attempt(() => {
    shape(grant, ["parentCompact", "signerPublicKey", "issuer", "grantId", "audiences",
      "issuedAt", "notBefore", "expiresAt", "holderThumbprint", "operations"]);
    const b = bounds(limits);
    const { parentCompact, signerPublicKey, holderThumbprint, ...fields } = grant;
    require(parentCompact instanceof Uint8Array && parentCompact.length <= limit(b, "compact_bytes"));
    const parent = Uint8Array.from(parentCompact);
    const source = unwrap(v2.decodeGrant(parent, b));
    const key = captureKey(signerPublicKey);
    require(holderThumbprint instanceof Uint8Array && holderThumbprint.length === 32);
    const child = unwrap(verifier.grantSigningInput({
      ...fields, parentCompact: parent, signerPublicKey: key,
      holderThumbprint: utf8Str(base64urlEncode(holderThumbprint)), depth: 0, offline: null,
    }, b));
    require(equalBytes(publicKeyThumbprintRaw(key), source.holderThumbprint) &&
      fields.issuer === source.issuer &&
      fields.notBefore >= source.notBefore && fields.expiresAt <= source.expiresAt &&
      fields.audiences.every((audience) => source.audiences.includes(audience)));

    const start = parent.indexOf(46) + 1;
    const permitted = operations(parent.subarray(start, parent.indexOf(46, start)), b);
    for (const [name, selectors] of operations(child.payloadSegment, b)) {
      const required = permitted.get(name);
      require(required && required.every((selector) =>
        selectors.some((candidate) => sameValue(selector, candidate))));
    }
    return prepare(PROFILE, child, key, b);
  });
}

export function assembleCompact(input: SigningInput<typeof PROFILE>, signature: Uint8Array): Result<Uint8Array> {
  return assemble(PROFILE, verifier.assembleCompact, input, signature);
}

export const { checkChain, checkEnvelope, decodeGrant, withdrawalContent } = verifier;
