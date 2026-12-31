import { sha256, strUtf8, type Result, type Tagged } from "@bounded-authority-protocol/verifier";
import { ARTIFACT_TYPE, prepareProof, proofFields, type ProofFields } from "./proof.js";
import { assemble, type SigningInput } from "./signing.js";
import { MAX_ARTIFACT_BYTES, attempt, b64, bounds, operation, require, shape, str, type Limits } from "./wire.js";

export interface Proof extends ProofFields {
  readonly operation: string;
  readonly castArguments: Tagged;
  readonly artifactBytes: Uint8Array;
  readonly artifactFormat: string;
}

export type ArtifactLimits = Limits;

const DOMAIN = strUtf8("BAP-ARTIFACT-PROOF\0ARTIFACT\0");

function resolveLimits(limits: ArtifactLimits) {
  const shared = bounds(limits);
  return { shared, artifactBytes: limits.artifact_bytes ?? MAX_ARTIFACT_BYTES };
}

function hashArtifact(artifact: Uint8Array, ceiling: number): Uint8Array {
  require(artifact instanceof Uint8Array && artifact.length > 0 && artifact.length <= ceiling);
  // The shared hasher updates over each part. It never creates a prefix-plus-artifact copy.
  const digest = sha256(DOMAIN, artifact);
  require(digest.some((byte) => byte !== 0));
  return digest;
}

/** Hashes the exact nonempty opaque artifact within the effective bounds. */
export function artifactDigest(artifact: Uint8Array, limits: ArtifactLimits = {}): Result<Uint8Array> {
  return attempt(() => hashArtifact(artifact, resolveLimits(limits).artifactBytes));
}

export function proofSigningInput(
  proof: Proof,
  limits: ArtifactLimits = {},
): Result<SigningInput<typeof ARTIFACT_TYPE>> {
  return attempt(() => {
    shape(proof, [...proofFields, "operation", "castArguments", "artifactBytes", "artifactFormat"]);
    const effective = resolveLimits(limits);
    operation(proof.operation, effective.shared);
    operation(proof.artifactFormat, effective.shared);
    const digest = hashArtifact(proof.artifactBytes, effective.artifactBytes);
    return prepareProof(ARTIFACT_TYPE, proof, proof.operation, proof.castArguments, {
      ba_art: str(b64(digest)), ba_art_f: str(proof.artifactFormat),
    }, effective.shared);
  });
}

export function assembleCompact(input: SigningInput<typeof ARTIFACT_TYPE>, signature: Uint8Array): Result<Uint8Array> {
  return attempt(() => assemble(ARTIFACT_TYPE, input, signature));
}
