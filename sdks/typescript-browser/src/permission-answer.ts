import {
  sha256, strUtf8, type Bounds, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";
import {
  ANSWER_TYPE, APPROVE_OPERATION, prepareProof, proofFields, type ProofFields,
} from "./proof.js";
import { canonicalRequest } from "./request.js";
import { assemble, type SigningInput } from "./signing.js";
import {
  attempt, b64, bounds, frameLength, limit, obj, require, shape, str, text, type Limits,
} from "./wire.js";

export interface Request {
  readonly operation: string;
  readonly castArguments: Tagged;
  readonly sessionId: string;
}

export interface Proof extends ProofFields {
  readonly request: Request;
  readonly selectedOption: string;
}

const DOMAIN = strUtf8("BAP-PERMISSION-ANSWER\0REQUEST\0");

function opaque(value: unknown, b: Bounds): asserts value is string {
  text(value, limit(b, "identifier_bytes"));
  require(!/[\x00-\x1f\x7f-\x9f]/.test(value));
}

function hashRequest(request: Request, b: Bounds): Uint8Array {
  shape(request, ["operation", "castArguments", "sessionId"]);
  opaque(request.sessionId, b);
  const encoded = canonicalRequest(request.operation, request.castArguments, b);
  const session = strUtf8(request.sessionId);
  return sha256(DOMAIN, frameLength(session), session, frameLength(encoded), encoded);
}

/** Computes the protocol's R over the exact session and bounded typed request. */
export function requestDigest(request: Request, limits?: Limits): Result<Uint8Array> {
  return attempt(() => hashRequest(request, bounds(limits)));
}

export function proofSigningInput(
  proof: Proof,
  limits?: Limits,
): Result<SigningInput<typeof ANSWER_TYPE>> {
  return attempt(() => {
    shape(proof, [...proofFields, "request", "selectedOption"]);
    const b = bounds(limits);
    opaque(proof.selectedOption, b);
    const digest = hashRequest(proof.request, b);
    const projection = obj({
      operation: str(proof.request.operation),
      arguments: proof.request.castArguments,
      session_id: str(proof.request.sessionId),
      request_digest: str(b64(digest)),
      selected_option: str(proof.selectedOption),
    });
    return prepareProof(ANSWER_TYPE, proof, APPROVE_OPERATION, projection, {}, b);
  });
}

export function assembleCompact(input: SigningInput<typeof ANSWER_TYPE>, signature: Uint8Array): Result<Uint8Array> {
  return attempt(() => assemble(ANSWER_TYPE, input, signature));
}
