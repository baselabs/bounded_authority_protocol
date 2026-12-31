// SPDX-License-Identifier: Apache-2.0

import { permissionAnswer as verifier, type Result } from "@bounded-authority-protocol/verifier";
import { ANSWER_TYPE, proofFields, type ProofFields } from "./proof.js";
import { validateArguments } from "./request.js";
import { assemble, captureKey, prepare, type SigningInput } from "./signing.js";
import { attempt, bounds, require, shape, unwrap, type Limits } from "./wire.js";

export type Request = verifier.Request;

export interface Proof extends ProofFields {
  readonly request: Request;
  readonly selectedOption: string;
}

function requestArguments(request: Request, b: ReturnType<typeof bounds>): void {
  shape(request, ["operation", "castArguments", "sessionId"]);
  validateArguments(request.castArguments, b);
}

export function requestDigest(request: Request, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(limits);
    requestArguments(request, b);
    return unwrap(verifier.requestDigest(request, b));
  });
}

export function proofSigningInput(proof: Proof, limits?: Limits): Result<SigningInput<typeof ANSWER_TYPE>> {
  return attempt(() => {
    shape(proof, [...proofFields, "request", "selectedOption"]);
    const b = bounds(limits);
    const { holderPublicKey, nonce, ...fields } = proof;
    const key = captureKey(holderPublicKey);
    require((nonce === null || typeof nonce === "string") && !Object.is(fields.issuedAt, -0));
    requestArguments(fields.request, b);
    const input = unwrap(verifier.proofSigningInput({
      ...fields, holderPublicKey: key, ...(nonce === null ? {} : { nonce }),
    }, b));
    return prepare(ANSWER_TYPE, input, key, b);
  });
}

export function assembleCompact(input: SigningInput<typeof ANSWER_TYPE>, signature: Uint8Array): Result<Uint8Array> {
  return assemble(ANSWER_TYPE, verifier.assembleCompact, input, signature);
}

export const { checkEnvelope, decodeProof } = verifier;
