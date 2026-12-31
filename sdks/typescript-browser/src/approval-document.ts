// SPDX-License-Identifier: Apache-2.0

import {
  approvalDocument as verifier, jsonDecode, type GrantProducer, type Result, type Tagged, type v2, type v3,
} from "@bounded-authority-protocol/verifier";
import { signingMessage } from "./signing.js";
import { attempt, bounds, record, redacted, require, shape, unwrap, type Limits } from "./wire.js";

export type Context = verifier.Context;
export type Cap = verifier.Cap;
export type Document = verifier.Document;
export type Challenge = verifier.Challenge;
export type Answer = verifier.Answer;
export type Credential = verifier.Credential;
export type AnswerFacts = verifier.AnswerFacts;

export interface GrantTerms extends Omit<verifier.GrantTerms, "operations"> {
  readonly operations: readonly Tagged[];
}

export interface ExpectedAnswer extends Omit<verifier.ExpectedAnswer, "bounds"> {
  readonly bounds?: Limits;
}

const contextFields = ["domain", "environment", "realm", "application"];
const answerFields = ["nonce", "credentialId", "authenticatorData", "clientDataJson", "signature"];
const challengeFields = ["documentDigest", "caseId", "revision", "slot", "role", "action", "nonce"];

export function grantPayload(...input:
  [version: 1, producer: GrantProducer, limits?: Limits] |
  [version: 2, producer: v2.GrantProducer, limits?: Limits] |
  [version: 3, producer: v3.GrantProducer, limits?: Limits]
): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(input[2]);
    switch (input[0]) {
      case 1: return unwrap(verifier.grantPayload(1, input[1], b));
      case 2: return unwrap(verifier.grantPayload(2, input[1], b));
      case 3: return unwrap(verifier.grantPayload(3, input[1], b));
    }
    throw new Error("invalid");
  });
}

export function invocationDigest(payload: Uint8Array, operation: string, args: Tagged, limits?: Limits): Result<Uint8Array> {
  return attempt(() => unwrap(verifier.invocationDigest(payload, operation, args, bounds(limits))));
}

export function encode(document: Document, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    shape(document, ["context", "requester", "initiator", "basis", "profileRevision", "grant", "effects", "form", "expiresAt"]);
    shape(document.context, contextFields);
    record(document.basis);
    shape(document.basis, ["kind", document.basis.kind === "parent_grant" ? "id" : "path"]);
    record(document.form);
    shape(document.form, ["kind", document.form.kind === "one_operation" ? "invocation" : "cap"]);
    if (document.form.kind === "standing" && document.form.cap !== null) {
      shape(document.form.cap, ["windowSeconds", "maxCount", "sumPath", "maxSum", "distinctPath", "maxDistinct", "releaseOnFinalResult"]);
    }
    require(Array.isArray(document.effects));
    for (const effect of document.effects) {
      record(effect);
      shape(effect, effect.kind === "absent" ? ["operation", "kind"] : ["operation", "kind", "digest"]);
    }
    return unwrap(verifier.encode(document, bounds(limits)));
  });
}

export function decode(raw: Uint8Array, limits?: Limits): Result<Document> {
  return attempt(() => ({ ...unwrap(verifier.decode(raw, bounds(limits))) }));
}

export function decodeGrant(raw: Uint8Array, limits?: Limits): Result<GrantTerms> {
  return attempt(() => {
    const b = bounds(limits);
    const terms = unwrap(verifier.decodeGrant(raw, b));
    const document = unwrap(verifier.decode(raw, b));
    // Preserve the original tagged operation tuples, including inert "all" selector fields.
    const payload = jsonDecode(document.grant, b);
    require(payload.t === "object");
    const operations = payload.v.get("operations");
    require(operations?.t === "array");
    return { ...terms, operations: operations.v };
  });
}

export function digest(raw: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => unwrap(verifier.digest(raw, bounds(limits))));
}

export function challenge(value: Challenge, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    shape(value, challengeFields);
    return unwrap(verifier.challenge(value, bounds(limits)));
  });
}

export function encodeAnswer(answer: Answer, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    shape(answer, answerFields);
    return unwrap(verifier.encodeAnswer(answer, bounds(limits)));
  });
}

export function decodeAnswer(raw: Uint8Array, limits?: Limits): Result<Answer> {
  return attempt(() => ({ ...unwrap(verifier.decodeAnswer(raw, bounds(limits))) }));
}

export async function verifyAnswer(raw: Uint8Array, answer: Uint8Array, expected: ExpectedAnswer): Promise<Result<AnswerFacts>> {
  return attempt(() => {
    record(expected);
    shape(expected, ["context", "caseId", "revision", "slot", "role", "action", "person", "nonce", "rpId", "origin", "time",
      "separation", "credential", ...(Object.hasOwn(expected, "bounds") ? ["bounds"] : [])]);
    shape(expected.context, contextFields);
    shape(expected.credential, ["credentialId", "person", "publicKey", "validFrom", "validBefore"]);
    const { publicKey, validFrom, validBefore } = expected.credential;
    record(publicKey);
    shape(publicKey, publicKey.algorithm === "es256" ? ["algorithm", "point"] : ["algorithm", "modulus", "exponent"]);
    require(![expected.time, validFrom, validBefore].some((time) => Object.is(time, -0)));
    const facts = unwrap(verifier.verifyAnswer(raw, answer, { ...expected, bounds: bounds(expected.bounds) }));
    return redacted(facts, "ApprovalDocument.AnswerFacts");
  });
}

export function grantSigningInput(raw: Uint8Array, kid: string, limits?: Limits): Result<{
  protectedSegment: Uint8Array; payloadSegment: Uint8Array; message: Uint8Array;
}> {
  return attempt(() => {
    const { protectedSegment, payloadSegment, kind } = unwrap(verifier.grantSigningInput(raw, kid, bounds(limits)));
    return { protectedSegment, payloadSegment, message: signingMessage({ protectedSegment, payloadSegment, kind }) };
  });
}
