// SPDX-License-Identifier: Apache-2.0

import { detachedArtifact as verifier, v2, type Result, type Tagged } from "@bounded-authority-protocol/verifier";
import { ARTIFACT_TYPE, proofFields, type ProofFields } from "./proof.js";
import { validateArguments } from "./request.js";
import { assemble, captureKey, prepare, type SigningInput } from "./signing.js";
import { attempt, bounds, limit, require, shape, unwrap, type Limits } from "./wire.js";

export interface Proof extends ProofFields {
  readonly operation: string;
  readonly castArguments: Tagged;
  readonly artifactBytes: Uint8Array;
  readonly artifactFormat: string;
}

export type ArtifactLimits = Limits;

export function artifactDigest(artifact: Uint8Array, limits?: ArtifactLimits): Result<Uint8Array> {
  return attempt(() => {
    const digest = unwrap(verifier.artifactDigest(artifact, bounds(limits)));
    require(digest.some((byte) => byte !== 0));
    return digest;
  });
}

export function proofSigningInput(
  proof: Proof, limits?: ArtifactLimits,
): Result<SigningInput<typeof ARTIFACT_TYPE>> {
  return attempt(() => {
    shape(proof, [...proofFields, "operation", "castArguments", "artifactBytes", "artifactFormat"]);
    const b = bounds(limits);
    const { artifactBytes, grantCompact, holderPublicKey, nonce, ...fields } = proof;
    const key = captureKey(holderPublicKey);
    require((nonce === null || typeof nonce === "string") && !Object.is(fields.issuedAt, -0));
    require(grantCompact instanceof Uint8Array && grantCompact.length <= limit(b, "compact_bytes"));
    const grant = Uint8Array.from(grantCompact);
    unwrap(v2.decodeGrant(grant, b));
    validateArguments(fields.castArguments, b);
    const artifactDigest = unwrap(verifier.artifactDigest(artifactBytes, b));
    const input = unwrap(verifier.proofSigningInput({
      ...fields, grantCompact: grant, holderPublicKey: key, artifactDigest, ...(nonce === null ? {} : { nonce }),
    }, b));
    return prepare(ARTIFACT_TYPE, input, key, b);
  });
}

export function assembleCompact(input: SigningInput<typeof ARTIFACT_TYPE>, signature: Uint8Array): Result<Uint8Array> {
  return assemble(ARTIFACT_TYPE, verifier.assembleCompact, input, signature);
}

export const {
  artifactDigestInit, artifactDigestUpdate, artifactDigestFinal, checkEnvelope, checkRequest,
  classifyRequest, consumptionRecord, decodeProof, ingestionReferenceDigest, recoveryFingerprint,
  recoveryFingerprintForFacts, verifyHolder,
} = verifier;
