// SPDX-License-Identifier: Apache-2.0

export const ARTIFACT_TYPE = "ba+artifact-proof";
export const ANSWER_TYPE = "ba+permission-answer-proof";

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
