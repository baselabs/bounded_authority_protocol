// SPDX-License-Identifier: Apache-2.0

import {
  BACKEND_ID, base64urlDecode, base64urlEncode, decodeGrant as decodeV1,
  es256VerifyStrict, grantSigningInput as signV1, jcsEncode, jsonDecode,
  parseSelector, requestDigest as requestV1, selectorMatches, sha256, strUtf8, utf8Str, v2, v3,
  type Bounds, type GrantDecoded, type GrantProducer, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";
import {
  array, attempt, b64, bounds, closed, equalBytes, int, integer,
  keyId, limit, members, number, obj, record, redacted, require, shape, str, string, text, unwrap, type Limits,
} from "./wire.js";

const DOCUMENT = "io.bounded-authority/approval-document";
const ANSWER = "io.bounded-authority/approval-answer";
const DOC_DOMAIN = "BAP-APPROVAL-DOCUMENT\0DOCUMENT\0";
const CHALLENGE_DOMAIN = "BAP-APPROVAL-DOCUMENT\0CHALLENGE\0";
const order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const digestInfo = new Uint8Array([
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
  0x01, 0x05, 0x00, 0x04, 0x20,
]);

export interface Context {
  readonly domain: string;
  readonly environment: string;
  readonly realm: string;
  readonly application: string;
}

export interface Cap {
  readonly windowSeconds: number;
  readonly maxCount: number | null;
  readonly sumPath: readonly string[] | null;
  readonly maxSum: number | null;
  readonly distinctPath: readonly string[] | null;
  readonly maxDistinct: number | null;
  readonly releaseOnFinalResult: boolean;
}

export interface Document {
  readonly context: Context;
  readonly requester: string;
  readonly initiator: string | null;
  readonly basis: {readonly kind: "parent_grant"; readonly id: string} |
    {readonly kind: "authority_profile"; readonly path: string};
  readonly profileRevision: string;
  readonly grant: Uint8Array;
  readonly effects: readonly ({readonly operation: string; readonly kind: "absent"} |
    {readonly operation: string; readonly kind: "statement"; readonly digest: Uint8Array})[];
  readonly form: {readonly kind: "one_operation"; readonly invocation: Uint8Array} |
    {readonly kind: "standing"; readonly cap: Cap | null};
  readonly expiresAt: number;
}

export interface GrantTerms extends Omit<GrantDecoded, "keyId" | "verification"> {
  readonly version: 1 | 2 | 3;
  readonly operations: readonly Tagged[];
}

export interface Challenge {
  readonly documentDigest: Uint8Array;
  readonly caseId: string;
  readonly revision: number;
  readonly slot: string;
  readonly role: string;
  readonly action: "approve" | "refuse";
  readonly nonce: Uint8Array;
}

export interface Answer {
  readonly nonce: Uint8Array;
  readonly credentialId: Uint8Array;
  readonly authenticatorData: Uint8Array;
  readonly clientDataJson: Uint8Array;
  readonly signature: Uint8Array;
}

export type PublicKey = {readonly algorithm: "es256"; readonly point: Uint8Array} |
  {readonly algorithm: "rs256"; readonly modulus: Uint8Array; readonly exponent: number};

export interface Credential {
  readonly credentialId: Uint8Array;
  readonly person: string;
  readonly publicKey: PublicKey;
  readonly validFrom: number;
  readonly validBefore: number | null;
}

export interface ExpectedAnswer extends Omit<Challenge, "documentDigest"> {
  readonly context: Context;
  readonly person: string;
  readonly rpId: string;
  readonly origin: string;
  readonly time: number;
  readonly separation: "required" | "not_required";
  readonly credential: Credential;
  readonly bounds?: Limits;
}

export interface AnswerFacts extends Challenge {
  readonly version: 1;
  readonly context: Context;
  readonly person: string;
  readonly credentialId: Uint8Array;
  readonly rpId: string;
  readonly origin: string;
  readonly signCount: number;
  readonly backupEligible: boolean;
  readonly backedUp: boolean;
  readonly grantId: string;
  readonly trust: "not_evaluated";
}

const contextKeys = ["domain", "environment", "realm", "application"] as const;
const capKeys = ["window_seconds", "max_count", "sum_path", "max_sum", "distinct_path",
  "max_distinct", "release_on_final_result"];
const answerKeys = ["nonce", "credentialId", "authenticatorData", "clientDataJson", "signature"];
const challengeKeys = ["documentDigest", "caseId", "revision", "slot", "role", "action", "nonce"];

export function concatenate(...values: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(values.reduce((size, bytes) => size + bytes.length, 0));
  let offset = 0;
  for (const value of values) {
    result.set(value, offset);
    offset += value.length;
  }
  return result;
}

export function domainHash(domain: string, value: Uint8Array): Uint8Array {
  return sha256(concatenate(strUtf8(domain), value));
}

export function approvalIdentifier(value: unknown, b: Bounds): asserts value is string {
  text(value, limit(b, "identifier_bytes"));
  require(!/[\x00-\x1f\x7f]/.test(value));
}

function readId(value: Tagged | undefined, b: Bounds): string {
  const id = string(value);
  approvalIdentifier(id, b);
  return id;
}

export function canonical(value: Uint8Array, b: Bounds): Tagged {
  require(value instanceof Uint8Array && value.length <= limit(b, "json_bytes"));
  const parsed = jsonDecode(value, b);
  require(equalBytes(value, jcsEncode(parsed, b)));
  return parsed;
}

export function rawRange(value: unknown, min: number, max: number): asserts value is Uint8Array {
  require(value instanceof Uint8Array && value.length >= min && value.length <= max);
}

export function nonzero(value: unknown): asserts value is Uint8Array {
  rawRange(value, 32, 32);
  require(value.some((byte) => byte !== 0));
}

function readBytes(value: Tagged | undefined, min: number, max: number): Uint8Array {
  require(value?.t === "string");
  const raw = base64urlDecode(value.v, max);
  rawRange(raw, min, max);
  return raw;
}

export function readDigest(value: Tagged | undefined): Uint8Array {
  const raw = readBytes(value, 32, 32);
  nonzero(raw);
  return raw;
}

function nullable<T>(value: Tagged | undefined, parse: (value: Tagged | undefined) => T): T | null {
  return value?.t === "null" ? null : parse(value);
}

function readContext(value: Tagged | undefined, b: Bounds): Context {
  const f = members(value);
  closed(f, contextKeys);
  return {domain: readId(f.get("domain"), b), environment: readId(f.get("environment"), b),
    realm: readId(f.get("realm"), b), application: readId(f.get("application"), b)};
}

function signingHeader(major: number, kid: string, b: Bounds): Uint8Array {
  return jcsEncode(obj({alg: str(major === 3 ? "ES256" : "EdDSA"), kid: str(kid), typ: str("ba+cap")}), b);
}

export function grantTerms(payload: Uint8Array, b: Bounds): GrantTerms {
  rawRange(payload, 1, limit(b, "decoded_segment_bytes"));
  require(Math.ceil(payload.length * 4 / 3) <= limit(b, "encoded_segment_bytes"));
  const fields = members(canonical(payload, b));
  const major = number(fields.get("v"));
  require(major === 1 || major === 2 || major === 3);
  // The pinned verifier exposes structural decoding through its compact API. The framing
  // here supplies only shape; the proposed payload is never presented for verification.
  const framingBounds = bounds(Object.fromEntries([...b.overrides].filter(([key]) =>
    key !== "compact_bytes" && key !== "encoded_segment_bytes" && key !== "decoded_segment_bytes")));
  const structuralSignature = new Uint8Array(64);
  structuralSignature[31] = 1;
  structuralSignature[63] = 1;
  const input = strUtf8(b64(signingHeader(major, "a", framingBounds)) + "." + b64(payload) + "." + b64(structuralSignature));
  const parse = major === 1 ? decodeV1 : major === 2 ? v2.decodeGrant : v3.decodeGrant;
  const {issuer, grantId, audiences, issuedAt, notBefore, expiresAt, holderThumbprint} = unwrap(parse(input, framingBounds));
  return {version: major, issuer, grantId, audiences, issuedAt, notBefore, expiresAt,
    holderThumbprint, operations: array(fields.get("operations"))};
}

function operationName(op: Tagged): string {
  return string(members(op).get("name"));
}

function singleOperation(terms: GrantTerms): readonly Tagged[] {
  require(terms.operations.length === 1);
  const selectors = array(members(terms.operations[0]).get("selectors"));
  const kinds = selectors.map((value) => string(members(value).get("kind")));
  require((kinds.length === 1 && kinds[0] === "all") ||
    (kinds.includes("equals") && kinds.every((kind) => ["equals", "lte", "gte"].includes(kind))));
  return selectors;
}

function covered(object: ReadonlyMap<string, Tagged>, equals: readonly (readonly string[])[],
  prefix: readonly string[] = []): boolean {
  for (const [key, value] of object) {
    const path = [...prefix, key];
    if (equals.some((id) => id.length === path.length && id.every((part, index) => part === path[index]))) continue;
    if (value.t !== "object" || value.v.size === 0 || !covered(value.v, equals, path)) return false;
  }
  return true;
}

export function invocationDigest(payload: Uint8Array, operation: string, args: Tagged, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(limits);
    const terms = grantTerms(payload, b);
    const selectors = singleOperation(terms);
    require(operationName(terms.operations[0]!) === operation);
    const request = terms.version === 1 ? requestV1 : terms.version === 2 ? v2.requestDigest : v3.requestDigest;
    const digest = unwrap(request(operation, args, b));
    const fields = members(args);
    const paths: (readonly string[])[] = [];
    for (const raw of selectors) {
      const matches = terms.version === 1 ? selectorMatches(parseSelector(raw, b), args) :
        terms.version === 2 ? v2.selectorMatches(v2.parseSelector(raw, b), args) :
        v3.selectorMatches(v3.parseSelector(raw, b), args);
      require(matches);
      const f = members(raw);
      if (string(f.get("kind")) === "equals") paths.push(array(f.get("path")).map(string));
    }
    require(fields.size === 0 ?
      selectors.length === 1 && string(members(selectors[0]).get("kind")) === "all" :
      covered(fields, paths));
    return digest;
  });
}

export function grantPayload(...input:
  [version: 1, producer: GrantProducer, limits?: Limits] |
  [version: 2, producer: v2.GrantProducer, limits?: Limits] |
  [version: 3, producer: v3.GrantProducer, limits?: Limits]
): Result<Uint8Array> {
  const [version, producer, limits] = input;
  return attempt(() => {
    const b = bounds(limits);
    const result = version === 1 ? signV1(producer, b) : version === 2 ?
      v2.grantSigningInput(producer, b) : version === 3 ? v3.grantSigningInput(producer, b) : {ok: false as const};
    const payload = base64urlDecode(unwrap(result).payloadSegment, limit(b, "decoded_segment_bytes"));
    grantTerms(payload, b);
    return payload;
  });
}

function readCap(value: Tagged | undefined, b: Bounds): Cap {
  const f = members(value);
  closed(f, capKeys);
  const windowSeconds = number(f.get("window_seconds"));
  const maxCount = nullable(f.get("max_count"), number);
  const maxSum = nullable(f.get("max_sum"), number);
  const maxDistinct = nullable(f.get("max_distinct"), number);
  const release = f.get("release_on_final_result");
  function readPath(value: Tagged | undefined, max: number | null): readonly string[] | null {
    const path = nullable(value, (item) => array(item).map(string));
    require((path === null) === (max === null));
    if (path) {
      require(path.length >= 1 && path.length <= limit(b, "path_segments"));
      for (const name of path) text(name, limit(b, "key_bytes"));
    }
    return path;
  }
  require(windowSeconds >= 1 && (maxCount === null || maxCount >= 1) &&
    (maxSum === null || maxSum >= 0) && (maxDistinct === null || maxDistinct >= 1) &&
    (maxCount !== null || maxSum !== null || maxDistinct !== null) && release?.t === "bool");
  return {windowSeconds, maxCount, maxSum, maxDistinct, releaseOnFinalResult: release.v,
    sumPath: readPath(f.get("sum_path"), maxSum), distinctPath: readPath(f.get("distinct_path"), maxDistinct)};
}

export function checkedDocument(raw: Uint8Array, b: Bounds): {document: Document; terms: GrantTerms} {
  const f = members(canonical(raw, b));
  closed(f, ["v", "profile", "context", "requester", "initiator", "basis", "profile_revision",
    "grant", "effects", "form", "expires_at"]);
  require(number(f.get("v")) === 1 && string(f.get("profile")) === DOCUMENT);
  const grant = jcsEncode(f.get("grant")!, b);
  const terms = grantTerms(grant, b);
  const entries = array(f.get("effects"));
  require(entries.length === terms.operations.length);
  const effects = entries.map((effect, index): Document["effects"][number] => {
    const e = members(effect);
    const operation = string(e.get("operation"));
    require(operation === operationName(terms.operations[index]!));
    if (string(e.get("kind")) === "absent") {
      closed(e, ["operation", "kind"]);
      return {operation, kind: "absent"};
    }
    require(string(e.get("kind")) === "statement");
    closed(e, ["operation", "kind", "digest"]);
    return {operation, kind: "statement", digest: readDigest(e.get("digest"))};
  });
  const bf = members(f.get("basis"));
  const kind = string(bf.get("kind"));
  let basis: Document["basis"];
  if (kind === "parent_grant") {
    closed(bf, ["kind", "id"]);
    basis = {kind, id: readId(bf.get("id"), b)};
  } else {
    require(kind === "authority_profile");
    closed(bf, ["kind", "path"]);
    basis = {kind, path: readId(bf.get("path"), b)};
  }
  const expiresAt = number(f.get("expires_at"));
  const ff = members(f.get("form"));
  const formKind = string(ff.get("kind"));
  let form: Document["form"];
  if (formKind === "one_operation") {
    closed(ff, ["kind", "invocation"]);
    singleOperation(terms);
    require(terms.expiresAt <= expiresAt);
    form = {kind: formKind, invocation: readDigest(ff.get("invocation"))};
  } else {
    require(formKind === "standing");
    closed(ff, ["kind", "cap"]);
    form = {kind: formKind, cap: nullable(ff.get("cap"), (value) => readCap(value, b))};
  }
  return {document: {
    context: readContext(f.get("context"), b), requester: readId(f.get("requester"), b),
    initiator: nullable(f.get("initiator"), (value) => readId(value, b)), basis,
    profileRevision: readId(f.get("profile_revision"), b), grant, effects, form, expiresAt,
  }, terms};
}

export function decode(raw: Uint8Array, limits?: Limits): Result<Document> {
  return attempt(() => checkedDocument(raw, bounds(limits)).document);
}

export function decodeGrant(raw: Uint8Array, limits?: Limits): Result<GrantTerms> {
  return attempt(() => checkedDocument(raw, bounds(limits)).terms);
}

export function documentDigest(raw: Uint8Array): Uint8Array {
  return domainHash(DOC_DOMAIN, raw);
}

export function digest(raw: Uint8Array, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    checkedDocument(raw, bounds(limits));
    return documentDigest(raw);
  });
}

function capTag(cap: Cap | null, b: Bounds): Tagged {
  if (cap === null) return {t: "null"};
  shape(cap, ["windowSeconds", "maxCount", "sumPath", "maxSum", "distinctPath", "maxDistinct", "releaseOnFinalResult"]);
  const optionalInt = (value: number | null): Tagged => value === null ? {t: "null"} : int(value);
  function optionalPath(value: readonly string[] | null): Tagged {
    if (value === null) return {t: "null"};
    require(Array.isArray(value) && value.length <= limit(b, "path_segments"));
    return {t: "array", v: value.map(str)};
  }
  return obj({window_seconds: int(cap.windowSeconds), max_count: optionalInt(cap.maxCount),
    max_sum: optionalInt(cap.maxSum), max_distinct: optionalInt(cap.maxDistinct),
    sum_path: optionalPath(cap.sumPath), distinct_path: optionalPath(cap.distinctPath),
    release_on_final_result: {t: "bool", v: cap.releaseOnFinalResult}});
}

function contextTag(context: Context): Tagged {
  shape(context, contextKeys);
  return obj({domain: str(context.domain), environment: str(context.environment), realm: str(context.realm),
    application: str(context.application)});
}

export function encode(document: Document, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(limits);
    shape(document, ["context", "requester", "initiator", "basis", "profileRevision", "grant", "effects", "form", "expiresAt"]);
    const terms = grantTerms(document.grant, b);
    require(Array.isArray(document.effects) && document.effects.length === terms.operations.length);
    record(document.basis);
    const basis = document.basis;
    require(basis.kind === "parent_grant" || basis.kind === "authority_profile");
    shape(basis, ["kind", basis.kind === "parent_grant" ? "id" : "path"]);
    record(document.form);
    const form = document.form;
    require(form.kind === "one_operation" || form.kind === "standing");
    shape(form, ["kind", form.kind === "one_operation" ? "invocation" : "cap"]);
    const effects = document.effects.map((effect: Document["effects"][number]): Tagged => {
      record(effect);
      require(effect.kind === "absent" || effect.kind === "statement");
      shape(effect, effect.kind === "absent" ? ["operation", "kind"] : ["operation", "kind", "digest"]);
      if (effect.kind === "absent") return obj({operation: str(effect.operation), kind: str(effect.kind)});
      nonzero(effect.digest);
      return obj({operation: str(effect.operation), kind: str(effect.kind), digest: str(b64(effect.digest))});
    });
    if (form.kind === "one_operation") nonzero(form.invocation);
    const encoded = jcsEncode(obj({
      v: int(1), profile: str(DOCUMENT), context: contextTag(document.context), requester: str(document.requester),
      initiator: document.initiator === null ? {t: "null"} : str(document.initiator),
      basis: basis.kind === "parent_grant" ? obj({kind: str(basis.kind), id: str(basis.id)}) :
        obj({kind: str(basis.kind), path: str(basis.path)}),
      profile_revision: str(document.profileRevision), grant: canonical(document.grant, b), effects: {t: "array", v: effects},
      form: form.kind === "one_operation" ? obj({kind: str(form.kind), invocation: str(b64(form.invocation))}) :
        obj({kind: str(form.kind), cap: capTag(form.cap, b)}),
      expires_at: int(document.expiresAt),
    }), b);
    checkedDocument(encoded, b);
    return encoded;
  });
}

export function grantSigningInput(raw: Uint8Array, kid: string, limits?: Limits): Result<{
  protectedSegment: Uint8Array; payloadSegment: Uint8Array; message: Uint8Array;
}> {
  return attempt(() => {
    const b = bounds(limits);
    const {document, terms} = checkedDocument(raw, b);
    keyId(kid, b);
    const header = signingHeader(terms.version, kid, b);
    require(header.length <= limit(b, "decoded_segment_bytes"));
    const protectedSegment = base64urlEncode(header);
    const payloadSegment = base64urlEncode(document.grant);
    const message = concatenate(protectedSegment, strUtf8("."), payloadSegment);
    require(protectedSegment.length <= limit(b, "encoded_segment_bytes") && message.length + 87 <= limit(b, "compact_bytes"));
    return {protectedSegment, payloadSegment, message};
  });
}

function challengeBytes(value: Challenge, b: Bounds): Uint8Array {
  shape(value, challengeKeys);
  for (const name of [value.caseId, value.slot, value.role]) approvalIdentifier(name, b);
  nonzero(value.documentDigest);
  nonzero(value.nonce);
  integer(value.revision, limit(b, "integer_magnitude"));
  require(value.revision >= 1 && (value.action === "approve" || value.action === "refuse"));
  const raw = jcsEncode(obj({digest: str(b64(value.documentDigest)), nonce: str(b64(value.nonce)),
    case_id: str(value.caseId), revision: int(value.revision), slot: str(value.slot),
    role: str(value.role), action: str(value.action)}), b);
  require(raw.length <= limit(b, "json_bytes"));
  return domainHash(CHALLENGE_DOMAIN, raw);
}

export function challenge(value: Challenge, limits?: Limits): Result<Uint8Array> {
  return attempt(() => challengeBytes(value, bounds(limits)));
}

function checkedAnswer(raw: Uint8Array, b: Bounds): Answer {
  const f = members(canonical(raw, b));
  closed(f, ["v", "profile", "nonce", "credential_id", "authenticator_data", "client_data_json", "signature"]);
  require(number(f.get("v")) === 1 && string(f.get("profile")) === ANSWER);
  return {nonce: readDigest(f.get("nonce")), credentialId: readBytes(f.get("credential_id"), 1, 1023),
    authenticatorData: readBytes(f.get("authenticator_data"), 37, 6144),
    clientDataJson: readBytes(f.get("client_data_json"), 1, 6144), signature: readBytes(f.get("signature"), 1, 512)};
}

export function decodeAnswer(raw: Uint8Array, limits?: Limits): Result<Answer> {
  return attempt(() => checkedAnswer(raw, bounds(limits)));
}

export function encodeAnswer(answer: Answer, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(limits);
    shape(answer, answerKeys);
    nonzero(answer.nonce);
    rawRange(answer.credentialId, 1, 1023);
    rawRange(answer.authenticatorData, 37, 6144);
    rawRange(answer.clientDataJson, 1, 6144);
    rawRange(answer.signature, 1, 512);
    const raw = jcsEncode(obj({v: int(1), profile: str(ANSWER), nonce: str(b64(answer.nonce)),
      credential_id: str(b64(answer.credentialId)), authenticator_data: str(b64(answer.authenticatorData)),
      client_data_json: str(b64(answer.clientDataJson)), signature: str(b64(answer.signature))}), b);
    require(raw.length <= limit(b, "json_bytes"));
    return raw;
  });
}

function fromBytes(raw: Uint8Array): bigint {
  let n = 0n;
  for (const byte of raw) n = (n << 8n) | BigInt(byte);
  return n;
}

function fixedBytes(value: bigint, size: number): Uint8Array<ArrayBuffer> {
  const output = new Uint8Array(size);
  for (let index = output.length - 1; index >= 0; index--) {
    output[index] = Number(value & 255n);
    value >>= 8n;
  }
  require(value === 0n);
  return output;
}

function esSignature(der: Uint8Array): Uint8Array<ArrayBuffer> {
  require(der.length >= 8 && der.length <= 72 && der[0] === 0x30 && der[1] === der.length - 2);
  let at = 2;
  function scalar(): bigint {
    require(der[at++] === 2);
    const size = der[at++];
    require(size !== undefined && size >= 1 && size <= 33 && at + size <= der.length);
    const first = der[at]!;
    require((first & 128) === 0 && (size === 1 || first !== 0 || (der[at + 1]! & 128) !== 0));
    const value = fromBytes(der.subarray(at, at + size));
    at += size;
    require(value > 0n && value < order);
    return value;
  }
  const r = scalar();
  const s = scalar();
  require(at === der.length);
  return concatenate(fixedBytes(r, 32), fixedBytes(s <= order / 2n ? s : order - s, 32));
}

function portableRsa(modulus: bigint, signature: bigint, size: number, message: Uint8Array): boolean {
  let value = signature;
  // 65,537 is sixteen squarings and one multiplication by the signature.
  for (let i = 0; i < 16; i++) value = (value * value) % modulus;
  value = (value * signature) % modulus;
  const expected = new Uint8Array(size);
  const digest = sha256(message);
  const paddingEnd = size - digestInfo.length - digest.length - 1;
  expected[1] = 1;
  expected.fill(0xff, 2, paddingEnd);
  expected.set(digestInfo, paddingEnd + 1);
  expected.set(digest, size - digest.length);
  return equalBytes(expected, fixedBytes(value, size));
}

async function verifySignature(key: PublicKey, message: Uint8Array<ArrayBuffer>,
  signature: Uint8Array): Promise<boolean> {
  record(key);
  if (key.algorithm === "es256") {
    shape(key, ["algorithm", "point"]);
    rawRange(key.point, 65, 65);
    return es256VerifyStrict(message, esSignature(signature), key.point);
  }
  require(key.algorithm === "rs256");
  shape(key, ["algorithm", "modulus", "exponent"]);
  const raw = key.modulus;
  rawRange(raw, 256, 512);
  require(key.exponent === 65537 && signature.length === raw.length && raw[0] !== 0 &&
    (raw.length !== 256 || raw[0]! >= 128) && (raw[raw.length - 1]! & 1) === 1);
  const modulus = fromBytes(raw), value = fromBytes(signature);
  require(value < modulus);
  const subtle = globalThis.crypto?.subtle;
  if (BACKEND_ID === "portable" || !subtle) return portableRsa(modulus, value, raw.length, message);
  const imported = await subtle.importKey("jwk", {kty: "RSA", n: b64(raw), e: "AQAB"},
    {name: "RSASSA-PKCS1-v1_5", hash: "SHA-256"}, false, ["verify"]);
  return subtle.verify("RSASSA-PKCS1-v1_5", imported, Uint8Array.from(signature), message);
}

export async function verifyAnswer(raw: Uint8Array, answer: Uint8Array, expected: ExpectedAnswer): Promise<Result<AnswerFacts>> {
  try {
    record(expected);
    shape(expected, ["context", "caseId", "revision", "slot", "role", "action", "person", "nonce", "rpId", "origin", "time",
      "separation", "credential", ...(Object.hasOwn(expected, "bounds") ? ["bounds"] : [])]);
    const b = bounds(expected.bounds);
    const {document, terms} = checkedDocument(raw, b);
    const assertion = checkedAnswer(answer, b);
    shape(expected.context, contextKeys);
    require(contextKeys.every((name) => document.context[name] === expected.context[name]));
    const credential = expected.credential;
    shape(credential, ["credentialId", "person", "publicKey", "validFrom", "validBefore"]);
    rawRange(credential.credentialId, 1, 1023);
    require(equalBytes(assertion.credentialId, credential.credentialId));
    require(expected.nonce instanceof Uint8Array && equalBytes(assertion.nonce, expected.nonce));
    const {person, rpId, origin, time} = expected;
    for (const value of [person, rpId, origin]) approvalIdentifier(value, b);
    for (const value of [time, credential.validFrom]) integer(value, limit(b, "integer_magnitude"));
    require(time < document.expiresAt && credential.validFrom <= time && person === credential.person);
    if (credential.validBefore !== null) {
      integer(credential.validBefore, limit(b, "integer_magnitude"));
      require(time < credential.validBefore);
    }
    require(expected.separation === "not_required" || (expected.separation === "required" &&
      document.initiator !== null && person !== document.initiator && person !== document.requester));
    const digest = documentDigest(raw);
    const inputs: Challenge = {documentDigest: digest, caseId: expected.caseId, revision: expected.revision,
      role: expected.role, slot: expected.slot, action: expected.action, nonce: expected.nonce};
    const token = challengeBytes(inputs, b);
    const client = members(jsonDecode(assertion.clientDataJson, b));
    const cross = client.get("crossOrigin");
    require(string(client.get("type")) === "webauthn.get" && string(client.get("origin")) === origin &&
      string(client.get("challenge")) === b64(token) && !client.has("topOrigin") && (cross === undefined || (cross.t === "bool" && !cross.v)));
    const auth = assertion.authenticatorData;
    const flags = auth[32]!;
    const backupEligible = (flags & 8) !== 0, backedUp = (flags & 16) !== 0;
    require(equalBytes(auth.subarray(0,32), sha256(strUtf8(rpId))) && (flags & 5) === 5 &&
      (flags & 64) === 0 && (backupEligible || !backedUp) && ((flags & 128) !== 0) === (auth.length > 37));
    const signatureInput = concatenate(auth, sha256(assertion.clientDataJson));
    require(await verifySignature(credential.publicKey, signatureInput, assertion.signature));
    const signCount = new DataView(auth.buffer, auth.byteOffset, auth.byteLength).getUint32(33);
    const facts: AnswerFacts = {...inputs, nonce: assertion.nonce, version: 1, context: document.context, person,
      credentialId: assertion.credentialId, rpId, origin, signCount, backupEligible, backedUp,
      grantId: terms.grantId, trust: "not_evaluated"};
    return {ok: true, value: redacted(facts, "ApprovalDocument.AnswerFacts")};
  } catch {
    return {ok: false};
  }
}
