// SPDX-License-Identifier: Apache-2.0

import {
  verifyStrict, type Bounds, type Result, type SigningInput as VerifierSigningInput,
} from "@bounded-authority-protocol/verifier";
import { attempt, limit, require, unwrap } from "./wire.js";

type Profile = "ba+artifact-proof" | "ba+permission-answer-proof" | "ba+cap-delegated";
type Assembler = (input: VerifierSigningInput, signature: Uint8Array, bounds: Bounds) => Result<Uint8Array>;
const prepareToken = Symbol();

/** The caller can read a copy of the bytes or pass this opaque value back to its profile. */
export interface SigningInput<P extends Profile> {
  readonly profile: P;
  readonly message: Uint8Array;
}

export function signingMessage(input: VerifierSigningInput): Uint8Array {
  const { protectedSegment, payloadSegment } = input;
  const message = new Uint8Array(protectedSegment.length + 1 + payloadSegment.length);
  message.set(protectedSegment);
  message[protectedSegment.length] = 46;
  message.set(payloadSegment, protectedSegment.length + 1);
  return message;
}

class Prepared<P extends Profile> implements SigningInput<P> {
  readonly #profile: P;
  readonly #message: Uint8Array;
  readonly #key: Uint8Array;
  readonly #input: VerifierSigningInput;
  readonly #bounds: Bounds;

  constructor(token: symbol, profile: P, input: VerifierSigningInput, key: Uint8Array, bounds: Bounds) {
    require(token === prepareToken);
    this.#profile = profile;
    this.#message = signingMessage(input);
    this.#key = key;
    this.#input = input;
    this.#bounds = bounds;
    Object.freeze(this);
  }

  get profile(): P {
    return this.#profile;
  }

  get message(): Uint8Array {
    return this.#message.slice();
  }

  static assemble<P extends Profile>(
    profile: P, assembler: Assembler, input: SigningInput<P>, signature: Uint8Array,
  ): Result<Uint8Array> {
    return attempt(() => {
      require(input instanceof Prepared && input.#profile === profile);
      require(signature instanceof Uint8Array && signature.length === 64);
      const snapshot = Uint8Array.from(signature);
      // The verifier's assembly checks encoding. This API also authenticates the signature.
      require(verifyStrict(input.#message, snapshot, input.#key));
      return unwrap(assembler(input.#input, snapshot, input.#bounds));
    });
  }
}

export function captureKey(key: Uint8Array): Uint8Array {
  require(key instanceof Uint8Array && key.length === 32);
  return Uint8Array.from(key);
}

export function prepare<P extends Profile>(
  profile: P, input: VerifierSigningInput, key: Uint8Array, bounds: Bounds,
): SigningInput<P> {
  // The compact must be able to carry the full signature under these bounds.
  require(limit(bounds, "decoded_segment_bytes") >= 64);
  return new Prepared(prepareToken, profile, input, key, bounds);
}

export const assemble = Prepared.assemble;
