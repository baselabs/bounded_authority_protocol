// SPDX-License-Identifier: Apache-2.0

import {
  budgetWindow as verifier, jwkEncodePublic, type Result,
} from "@bounded-authority-protocol/verifier";
import { attempt, bounds, record, redacted, redactedFields, require, shape, unwrap, type Limits } from "./wire.js";

export type DecodedBudgetWindow = verifier.DecodedBudgetWindow;
export type BudgetWindowFacts = verifier.BudgetWindowFacts;
export type HistoricalPublicKey = verifier.ExpectedBudgetWindow["attestor"];
export type Headroom = verifier.Headroom;

export interface ExpectedBudgetWindow extends Omit<verifier.ExpectedBudgetWindow, "bounds"> {
  readonly bounds?: Limits;
}

export function decodeAttestation(compact: Uint8Array, limits?: Limits): Result<DecodedBudgetWindow> {
  return attempt(() => redacted(unwrap(verifier.decodeAttestation(compact, bounds(limits))), "BudgetWindow.Decoded"));
}

export function verifyAttestation(compact: Uint8Array, expected: ExpectedBudgetWindow): Result<BudgetWindowFacts> {
  return attempt(() => {
    record(expected);
    shape(expected, ["attestor", "issuer", "audience", "budget", "grantDigest", "unit", "minSeq", "maxAge", "now",
      ...(Object.hasOwn(expected, "bounds") ? ["bounds"] : [])]);
    shape(expected.attestor, ["keyId", "publicKey", "validFrom", "validBefore"]);
    const b = bounds(expected.bounds);
    const facts = unwrap(verifier.verifyAttestation(compact, { ...expected, bounds: b }));
    // The prior fingerprint path required the public JWK to fit these bounds.
    jwkEncodePublic(expected.attestor.publicKey, b);
    require(!Object.is(expected.attestor.validFrom, -0) && !Object.is(expected.attestor.validBefore, -0));
    return redacted({ ...facts }, "BudgetWindow.Facts");
  });
}

export function allotmentHeadroom(facts: BudgetWindowFacts, draw: number): Headroom {
  try {
    const fields = redactedFields(facts);
    record(fields);
    return verifier.allotmentHeadroom(fields, draw);
  } catch {
    return { ok: false, error: "exceeded" };
  }
}

export function grantDigest(compact: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => unwrap(verifier.grantDigest(compact, bounds(limits))));
}

export function attestationDigest(compact: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => unwrap(verifier.attestationDigest(compact, bounds(limits))));
}

export const { assembleCompact, attestationSigningInput, equivocation, verifySuccessor } = verifier;
