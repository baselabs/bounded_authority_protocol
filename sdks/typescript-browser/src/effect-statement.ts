// SPDX-License-Identifier: Apache-2.0

import { effectStatement as verifier, type Result } from "@bounded-authority-protocol/verifier";
import { attempt, bounds, record, redacted, shape, unwrap, type Limits } from "./wire.js";

export type Statement = verifier.Statement;
export type Facts = verifier.Facts;
export interface Expected extends Omit<verifier.Expected, "bounds"> {
  readonly bounds?: Limits;
}

export function grantDigest(payload: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => unwrap(verifier.grantDigest(payload, bounds(limits))));
}

export const profileDigest = verifier.profileDigest;

export function decode(content: Uint8Array, limits?: Limits): Result<Statement> {
  return attempt(() => ({ ...unwrap(verifier.decode(content, bounds(limits))) }));
}

export function encode(statement: Statement, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    shape(statement, ["application", "operation", "request", "target", "preconditions", "purpose", "effect"]);
    shape(statement.request, ["kind", "digest"]);
    shape(statement.target, ["id", "version"]);
    return unwrap(verifier.encode(statement, bounds(limits)));
  });
}

export function verify(raw: Uint8Array, assertion: Uint8Array, content: Uint8Array, expected: Expected): Result<Facts> {
  return attempt(() => {
    record(expected);
    shape(expected, ["documentDigest", "attestor", "issuer", "audience", "purpose", "time",
      ...(Object.hasOwn(expected, "bounds") ? ["bounds"] : [])]);
    const facts = unwrap(verifier.verify(raw, assertion, content, { ...expected, bounds: bounds(expected.bounds) }));
    return redacted(facts, "EffectStatement.Facts");
  });
}
