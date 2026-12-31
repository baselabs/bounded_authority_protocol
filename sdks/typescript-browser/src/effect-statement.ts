// SPDX-License-Identifier: Apache-2.0

import {
  contentAssertion, jcsEncode, sha256, strUtf8, type Bounds, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";
import {
  approvalIdentifier, canonical, checkedDocument, documentDigest, domainHash, grantTerms, nonzero, readDigest,
} from "./approval-document.js";
import {
  attempt, b64, bounds, closed, equalBytes, int, members, number, obj, operation,
  record, redacted, require, shape, str, string, unwrap, type Limits,
} from "./wire.js";

const PROFILE = "io.bounded-authority/effect-statement";

export interface Statement {
  readonly application: string;
  readonly operation: string;
  readonly request: {readonly kind: "invocation" | "grant"; readonly digest: Uint8Array};
  readonly target: {readonly id: string; readonly version: string};
  readonly preconditions: Uint8Array | null;
  readonly purpose: string;
  readonly effect: string;
}

export interface Expected {
  readonly documentDigest: Uint8Array;
  readonly attestor: contentAssertion.ExpectedContentAssertion["attestor"];
  readonly issuer: string;
  readonly audience: string;
  readonly purpose: string;
  readonly time: number;
  readonly bounds?: Limits;
}

export interface Facts extends Statement {
  readonly version: 1;
  readonly assertionDigest: Uint8Array;
  readonly documentDigest: Uint8Array;
  readonly attestorKeyId: string;
  readonly trust: "not_evaluated";
}

function hashGrant(payload: Uint8Array): Uint8Array {
  return domainHash("BAP-EFFECT-STATEMENT\0GRANT\0", payload);
}

export function grantDigest(payload: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    grantTerms(payload, bounds(limits));
    return hashGrant(payload);
  });
}

export function profileDigest(): Uint8Array {
  return sha256(strUtf8(PROFILE));
}

function checkedContent(content: Uint8Array, b: Bounds): Statement {
  const f = members(canonical(content, b));
  closed(f, ["v", "profile", "application", "operation", "purpose", "effect", "preconditions", "request", "target"]);
  require(number(f.get("v")) === 1 && string(f.get("profile")) === PROFILE);
  const application = string(f.get("application")), purpose = string(f.get("purpose"));
  approvalIdentifier(application, b);
  approvalIdentifier(purpose, b);
  const op = string(f.get("operation"));
  operation(op, b);
  const effect = string(f.get("effect"));
  require(effect.length > 0);
  const t = members(f.get("target"));
  closed(t, ["id", "version"]);
  const id = string(t.get("id")), version = string(t.get("version"));
  approvalIdentifier(id, b);
  approvalIdentifier(version, b);
  const r = members(f.get("request"));
  closed(r, ["kind", "digest"]);
  const kind = string(r.get("kind"));
  require(kind === "invocation" || kind === "grant");
  const pre = f.get("preconditions");
  return {application, purpose, operation: op, effect, target: {id, version},
    request: {kind, digest: readDigest(r.get("digest"))}, preconditions: pre?.t === "null" ? null : readDigest(pre)};
}

export function decode(content: Uint8Array, limits?: Limits): Result<Statement> {
  return attempt(() => checkedContent(content, bounds(limits)));
}

export function encode(statement: Statement, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(limits);
    shape(statement, ["application", "operation", "request", "target", "preconditions", "purpose", "effect"]);
    shape(statement.request, ["kind", "digest"]);
    shape(statement.target, ["id", "version"]);
    nonzero(statement.request.digest);
    if (statement.preconditions !== null) nonzero(statement.preconditions);
    const preconditions: Tagged = statement.preconditions === null ? {t: "null"} : str(b64(statement.preconditions));
    const raw = jcsEncode(obj({v: int(1), profile: str(PROFILE), application: str(statement.application),
      operation: str(statement.operation), purpose: str(statement.purpose), effect: str(statement.effect),
      request: obj({kind: str(statement.request.kind), digest: str(b64(statement.request.digest))}),
      target: obj({id: str(statement.target.id), version: str(statement.target.version)}), preconditions}), b);
    checkedContent(raw, b);
    return raw;
  });
}

export function verify(raw: Uint8Array, assertion: Uint8Array, content: Uint8Array, expected: Expected): Result<Facts> {
  return attempt(() => {
    record(expected);
    shape(expected, ["documentDigest", "attestor", "issuer", "audience", "purpose", "time",
      ...(Object.hasOwn(expected, "bounds") ? ["bounds"] : [])]);
    const b = bounds(expected.bounds);
    const {document, terms} = checkedDocument(raw, b);
    const digest = documentDigest(raw);
    nonzero(expected.documentDigest);
    require(equalBytes(digest, expected.documentDigest));
    const statement = checkedContent(content, b);
    require(statement.application === document.context.application && statement.purpose === expected.purpose);
    const request = document.form.kind === "one_operation" ?
      {kind: "invocation", digest: document.form.invocation} : {kind: "grant", digest: hashGrant(document.grant)};
    require(statement.request.kind === request.kind && equalBytes(statement.request.digest, request.digest));
    const assertionDigest = unwrap(contentAssertion.assertionDigest(assertion, b));
    const entry = document.effects.find(({operation}) => operation === statement.operation);
    require(entry?.kind === "statement" && equalBytes(entry.digest, assertionDigest));
    const signed = unwrap(contentAssertion.verifyAssertion(assertion, {
      attestor: expected.attestor, issuer: expected.issuer, audience: expected.audience,
      subject: terms.grantId, profile: PROFILE, profileDigest: profileDigest(),
      contentDigest: unwrap(contentAssertion.contentDigest(content, b)), now: expected.time, bounds: b,
    }));
    const facts: Facts = {...statement, version: 1, assertionDigest, documentDigest: digest,
      attestorKeyId: signed.attestorKeyId, trust: "not_evaluated"};
    return redacted(facts, "EffectStatement.Facts");
  });
}
