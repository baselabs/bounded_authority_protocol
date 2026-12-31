// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import test from "node:test";
import {
  base64urlEncode, boundsNew, budgetAssertion, budgetWindow, detachedArtifact, evidenceArchive, holderAdmission,
  jsonDecode, offlineGrant, publicKeyThumbprintRaw, queryProjection, sessionBounds, signedResponse,
  strUtf8, toolCallArtifact, utf8Str, v2,
} from "../dist/bap-browser-profiles.mjs";
import { take } from "./corpus.mjs";

const bounds = boundsNew({ artifact_bytes: 4096, response_body_bytes: 1024 });
const issuer = "urn:example:issuer";
const audience = "urn:example:service";
const operation = "record.read";
const invocationId = "123e4567-e89b-42d3-a456-426614174000";
const time = 20;
const { subtle } = webcrypto;

async function signer(keyId) {
  const { publicKey, privateKey } = await subtle.generateKey("Ed25519", false, ["sign", "verify"]);
  assert.equal(privateKey.extractable, false);
  return {
    keyId, publicKey: new Uint8Array(await subtle.exportKey("raw", publicKey)),
    sign: async (bytes) => new Uint8Array(await subtle.sign("Ed25519", privateKey, bytes)),
  };
}

async function compact(signer, prepared, assemble) {
  const input = take(prepared);
  const message = Buffer.concat([input.protectedSegment, strUtf8("."), input.payloadSegment]);
  return take(assemble(input, await signer.sign(message), bounds));
}

function grantFields(root, holder) {
  return {
    keyId: root.keyId, issuer, grantId: "grant-1", audiences: [audience],
    issuedAt: 10, notBefore: 11, expiresAt: 60,
    holderThumbprint: utf8Str(base64urlEncode(publicKeyThumbprintRaw(holder.publicKey))),
    operations: [{ name: operation, selectors: ["all"] }],
  };
}

test("bundle verifies signed offline grants, budget assertions, session bounds and responses", async () => {
  const root = await signer("issuer-1");
  const holder = await signer("holder-1");
  const trustedIssuer = { keyId: root.keyId, publicKey: root.publicKey };
  const historical = { ...trustedIssuer, validFrom: 0, validBefore: null };

  const offline = await compact(root, offlineGrant.grantSigningInput({
    ...grantFields(root, holder),
    limits: { count: 2, currency: "USD", value: 10, windowEnd: 50, freshness: 10 },
  }, bounds), offlineGrant.assembleCompact);
  const offlineFacts = take(offlineGrant.verifyGrant(offline, trustedIssuer, {
    issuer, audience, evaluationTime: time, clockSkew: 0, bounds,
  }));
  assert.equal(offlineFacts.windowEnd, 50);

  const grantDigest = new Uint8Array(await subtle.digest("SHA-256", offline));
  const budget = await compact(root, budgetAssertion.signingInput({
    keyId: root.keyId, jti: "budget-1", iss: issuer, aud: audience, grantDigest,
    currency: "USD", cap: 100, spent: 30, seq: 1, windowStart: 11, windowEnd: 50, iat: 12,
  }, bounds), budgetAssertion.assembleCompact);
  const budgetFacts = take(budgetAssertion.verify(budget, offline, {
    rootKeys: [historical], issuer, audience, minSeq: 1, now: time, bounds,
  }));
  assert.equal(take(budgetAssertion.headroom(budget, budgetFacts, 60)), 10);

  const context = { issuer, audience, buildIdentity: "build-1", decisionId: "decision-1", nonce: "challenge-1" };
  const statement = await compact(root, sessionBounds.boundsStatementSigningInput({
    ...context, issuerKeyId: root.keyId, issuedAt: 10, notBefore: 11, expiresAt: 60,
    sandboxBounds: { fileSystemRoots: [{ path: "/work", mode: "read" }], commandPatterns: [], networkDestinations: [] },
  }, bounds), sessionBounds.assembleBoundsStatement);
  const statementFacts = take(sessionBounds.checkBoundsStatement(statement, {
    ...context, trustedIssuer: historical, evaluationTime: time, clockSkew: 0, seenNonces: [], bounds,
  }));
  assert.equal(statementFacts.verification, "signature_and_binding");

  const content = strUtf8("exact response");
  const contextDigest = statementFacts.statementDigest;
  const requestDigest = take(v2.requestDigest(operation, jsonDecode(strUtf8("{}")), bounds));
  const response = await compact(root, signedResponse.responseSigningInput({
    responderKeyId: root.keyId, iss: issuer, aud: audience, iat: time,
    status: 200, requestDigest, contextDigest, content, provenance: ["build=1"],
  }, bounds), signedResponse.assembleCompact);
  assert.equal(take(signedResponse.verifyResponse(response, {
    responder: historical, issuer, audience, status: 200, requestDigest, contextDigest, content, bounds,
  })).verification, "signature_and_binding");
});

test("bundle verifies signed query and tool-call bindings, reads a holder admission and checks a journal", async () => {
  const root = await signer("issuer-1");
  const holder = await signer("holder-1");
  const producer = grantFields(root, holder);
  const grant = await compact(root, v2.grantSigningInput(producer, bounds), v2.assembleCompact);
  const expected = {
    trustedIssuer: { keyId: root.keyId, publicKey: root.publicKey },
    issuer, audience, evaluationTime: time, clockSkew: 0, proofMaxAge: 60,
    nonce: { kind: "not_required" }, bounds,
  };
  async function signArtifact(artifactBytes, artifactFormat, castArguments) {
    const input = take(detachedArtifact.proofSigningInput({
      holderPublicKey: holder.publicKey, grantCompact: grant, proofId: "proof-1", issuedAt: time,
      nonce: null, artifactBytes, artifactFormat, operation, castArguments, invocationId,
    }, { artifact_bytes: 4096 }));
    return take(detachedArtifact.assembleCompact(input, await holder.sign(input.message)));
  }

  const query = take(queryProjection.project({
    resource: "record", field: "read", arguments: [["ratio", ["float", 3]]],
    filter: ["true"], selections: [["name"]], sort: [], page: {},
  }, bounds));
  const queryBytes = take(queryProjection.artifact(query, bounds));
  const queryFormat = "io.bounded-authority/query-projection";
  const queryProof = await signArtifact(queryBytes, queryFormat, query);
  const state = take(detachedArtifact.artifactDigestInit(bounds));
  const part = take(detachedArtifact.artifactDigestUpdate(state, queryBytes.subarray(0, 1)));
  const complete = take(detachedArtifact.artifactDigestUpdate(part, queryBytes.subarray(1)));
  const digest = take(detachedArtifact.artifactDigestFinal(complete));
  assert.deepEqual(digest, take(detachedArtifact.artifactDigest(queryBytes)));
  const admission = take(detachedArtifact.verifyHolder(grant, queryProof, {
    ...expected, artifactFormat: queryFormat, artifactDigest: digest,
  }));
  assert.deepEqual(holderAdmission.holderPublicKey(admission), holder.publicKey);
  assert.equal(holderAdmission.operation(admission), operation);
  assert.equal(take(detachedArtifact.checkRequest(admission, {
    invocationId, operation, castArguments: take(queryProjection.decode(queryBytes, bounds)),
  })).authorization, "not_evaluated");

  const artifactFormat = "io.bounded-authority/mcp-tool-call";
  const castArguments = jsonDecode(strUtf8('{"id":7}'));
  const toolProof = await signArtifact(strUtf8('{"arguments":{"id":7},"name":"record.read"}'), artifactFormat, castArguments);
  const frame = strUtf8(JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: operation, arguments: { id: 7 }, _meta: {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.bounded-authority/capability-authorization": { grant: utf8Str(grant), proof: utf8Str(toolProof) },
    } },
  }));
  const tool = take(toolCallArtifact.prepare(frame, {
    artifactFormat, operation, requiredCapabilities: [], transitMetadataKeys: [],
  }, bounds));
  const checked = take(detachedArtifact.checkEnvelope(tool.credentials.grant, tool.credentials.proof, {
    ...expected, artifactFormat: tool.artifactFormat, artifactDigest: tool.artifactDigest,
    invocationId, operation: tool.operation, castArguments: tool.castArguments,
  }));
  assert.equal(checked.authorization, "not_evaluated");

  const record = { amount: 1, unit: "count", endpoint: "service", sequence: 1,
    grantId: producer.grantId, eventTime: time, invocationId, operation };
  const journal = take(detachedArtifact.consumptionRecord.encode(record, bounds));
  const journalProof = await signArtifact(journal, "io.bounded-authority/consumption-record", castArguments);
  assert.equal(take(detachedArtifact.consumptionRecord.check(grant, journalProof, journal, {
    ...expected, record, castArguments,
  })).authorization, "not_evaluated");
});

test("bundle verifies a signed evidence archive witness receipt", async () => {
  const witness = await signer("witness-1");
  const measured = take(evidenceArchive.measurePart([strUtf8("retained evidence")], bounds));
  const witnessedAtUs = 1_000_000;
  const timestamp = Buffer.alloc(8);
  timestamp.writeBigInt64BE(BigInt(witnessedAtUs));
  const message = Buffer.concat([
    strUtf8("BA-WITNESS\0"), strUtf8(Buffer.from(measured.digest).toString("hex")), timestamp,
  ]);
  const record = {
    kind: "witness", ref: "receipt-1", values: {
      part: "evidence-1", digest: measured.digest, witnessedAtUs, signature: await witness.sign(message),
      keyFingerprint: publicKeyThumbprintRaw(witness.publicKey), class: "independent",
    },
  };
  take(evidenceArchive.verifyWitness(record, measured.digest, witness.publicKey, bounds));
});

test("bundle compares verified budget windows for succession and equivocation", async () => {
  const attestor = await signer("attestor-1");
  const grantDigest = new Uint8Array(32).fill(7);
  async function verified(claims) {
    const signed = await compact(attestor, budgetWindow.attestationSigningInput({
      attestorKeyId: attestor.keyId, iss: issuer, aud: audience, budget: "budget-1", unit: "count",
      grantDigest, allot: 10, windowStart: 10, windowEnd: 60, iat: 12, nbf: 12, exp: 50, ...claims,
    }, bounds), budgetWindow.assembleCompact);
    return take(budgetWindow.verifyAttestation(signed, {
      attestor: { keyId: attestor.keyId, publicKey: attestor.publicKey, validFrom: 0, validBefore: null },
      issuer, audience, budget: "budget-1", grantDigest, unit: "count", minSeq: 1, maxAge: 60, now: time,
    }));
  }
  const first = await verified({ jti: "window-1", seq: 1 });
  const next = await verified({ jti: "window-2", seq: 2 });
  const conflicting = await verified({ jti: "window-3", seq: 1 });

  assert.equal(budgetWindow.verifySuccessor(first, next).ok, true);
  assert.deepEqual(budgetWindow.verifySuccessor(next, first), { ok: false });
  assert.equal(budgetWindow.equivocation(first, conflicting), true);
  assert.equal(budgetWindow.equivocation(first, first), false);
  assert.equal(budgetWindow.equivocation(first, next), false);
});
