import {
  base64urlEncode, jcsEncode, jsonDecode, jwkDecodePublic, jwkEncodePublic,
  strUtf8, utf8Str, verifyStrict, type Bounds, type Tagged,
} from "@bounded-authority-protocol/verifier";
import { bytes, closed, limit, readCompact, require, string } from "./wire.js";

type Profile = "ba+artifact-proof" | "ba+permission-answer-proof" | "ba+cap-delegated";
type Check = (compact: Uint8Array) => void;
const prepareToken = Symbol();

/** The caller can read a copy of the bytes or pass this opaque value back to its profile. */
export interface SigningInput<P extends Profile> {
  readonly profile: P;
  readonly message: Uint8Array;
}

class Prepared<P extends Profile> implements SigningInput<P> {
  readonly #profile: P;
  readonly #message: Uint8Array;
  readonly #key: Uint8Array;
  readonly #check: Check;

  constructor(token: symbol, profile: P, message: Uint8Array, key: Uint8Array, check: Check) {
    require(token === prepareToken);
    this.#profile = profile;
    this.#message = message;
    this.#key = key;
    this.#check = check;
    Object.freeze(this);
  }

  get profile(): P {
    return this.#profile;
  }

  get message(): Uint8Array {
    return this.#message.slice();
  }

  static assemble<P extends Profile>(
    profile: P,
    input: SigningInput<P>,
    signature: Uint8Array,
  ): Uint8Array {
    require(input instanceof Prepared && input.#profile === profile);
    bytes(signature, 64);
    const snapshot = Uint8Array.from(signature);
    // verifyStrict applies S1 before entering its selected backend.
    require(verifyStrict(input.#message, snapshot, input.#key));
    const compact = appendSignature(input.#message, snapshot);
    input.#check(compact);
    return compact;
  }
}

function appendSignature(message: Uint8Array, signature: Uint8Array): Uint8Array {
  const segment = base64urlEncode(signature);
  const compact = new Uint8Array(message.length + 1 + segment.length);
  compact.set(message);
  compact[message.length] = 46;
  compact.set(segment, message.length + 1);
  return compact;
}

export function publicJwk(key: Uint8Array, bounds: Bounds): Tagged {
  return jsonDecode(jwkEncodePublic(key, bounds), bounds);
}

export function holderCompact(compact: Uint8Array, profile: Profile, bounds: Bounds, canonical = true) {
  const parsed = readCompact(compact, bounds, canonical);
  closed(parsed.header, ["alg", "jwk", "typ"]);
  require(string(parsed.header.get("alg")) === "EdDSA" &&
    string(parsed.header.get("typ")) === profile);
  const jwk = parsed.header.get("jwk");
  require(jwk?.t === "object");
  const publicKey = jwkDecodePublic(jcsEncode(jwk, bounds), bounds);
  require(publicKey.ok);
  return { ...parsed, publicKey: publicKey.value };
}

export function prepare<P extends Profile>(
  profile: P,
  header: Tagged,
  payload: Tagged,
  key: Uint8Array,
  bounds: Bounds,
  check: Check,
): SigningInput<P> {
  const encode = (value: Tagged) => {
    const raw = jcsEncode(value, bounds);
    require(raw.length <= limit(bounds, "decoded_segment_bytes"));
    const segment = base64urlEncode(raw);
    require(segment.length <= limit(bounds, "encoded_segment_bytes"));
    return utf8Str(segment);
  };
  const message = strUtf8(encode(header) + "." + encode(payload));
  // The zero placeholder is parsed for structure and bounds only. It is never returned or signed.
  check(appendSignature(message, new Uint8Array(64)));
  return new Prepared(prepareToken, profile, message, key, check);
}

export function assemble<P extends Profile>(
  profile: P,
  input: SigningInput<P>,
  signature: Uint8Array,
): Uint8Array {
  return Prepared.assemble(profile, input, signature);
}
