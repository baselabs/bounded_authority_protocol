// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { inspect } from "node:util";
import { strUtf8, utf8Str } from "@bounded-authority-protocol/verifier";
import { approvalDocument, effectStatement } from "@baselabs/bap-browser-profiles";
import { agrees, b64, load, raw, tagged, take, unique } from "./corpus.mjs";

function challengeFields(value) {
  const { digest, case_id, revision, slot, role, action, nonce, ...unknown } = value;
  return {
    documentDigest: raw(digest), caseId: case_id, revision, slot, role, action,
    nonce: raw(nonce), ...unknown,
  };
}

function expectedAnswer(row) {
  const { context, case_id, revision, slot, role, action, person, nonce, rp_id, origin, time,
    separation, credential } = row;
  const publicKey = credential?.public_key;
  return {
    context, caseId: case_id, revision, slot, role, action, person, nonce: raw(nonce),
    rpId: rp_id, origin, time, separation,
    credential: credential && {
      credentialId: raw(credential.credential_id), person: credential.person,
      publicKey: publicKey.algorithm === "es256"
        ? { algorithm: "es256", point: raw(publicKey.point) }
        : { algorithm: "rs256", modulus: raw(publicKey.modulus), exponent: publicKey.exponent },
      validFrom: credential.valid_from, validBefore: credential.valid_before,
    },
  };
}

test("approval documents and passkey answers replay the independent corpus", async () => {
  for (const row of unique(load("application-profiles/approval-document").get("cases.json"))) {
    const { id, expected, limits } = row;
    switch (row.surface) {
    case "document": {
      const bytes = raw(row.document);
      const decoded = approvalDocument.decode(bytes, limits);
      agrees(decoded, expected.verdict, id);
      if (!decoded.ok) break;
      const value = decoded.value;
      assert.equal(b64(value.grant), expected.grant_payload, id);
      assert.deepEqual(take(approvalDocument.encode(value, limits), id), bytes, id);
      assert.equal(b64(take(approvalDocument.digest(bytes, limits), id)), expected.digest, id);
      const terms = take(approvalDocument.decodeGrant(bytes, limits), id);
      assert.equal(terms.grantId, "grant-1", id);
      if (/^standing-v[123]-aud-array$/.test(id)) {
        const producer = {
          keyId: row.key_id, issuer: terms.issuer, grantId: terms.grantId, audiences: terms.audiences,
          issuedAt: terms.issuedAt, notBefore: terms.notBefore, expiresAt: terms.expiresAt,
          holderThumbprint: b64(terms.holderThumbprint), operations: [{ name: "read", selectors: ["all"] }],
        };
        assert.equal(b64(take(approvalDocument.grantPayload(terms.version, producer, limits), id)),
          expected.grant_payload, id);
      }
      assert.equal(utf8Str(take(approvalDocument.grantSigningInput(bytes, row.key_id, limits), id).message),
        expected.signing_input, id);
      if (expected.invocation) {
        assert.equal(b64(take(approvalDocument.invocationDigest(value.grant, "read", tagged(row.arguments), limits), id)),
          expected.invocation, id);
      }
      break;
    }
    case "invocation": {
      const result = approvalDocument.invocationDigest(
        raw(row.grant_payload), row.operation, tagged(row.arguments), limits,
      );
      agrees(result, expected.verdict, id);
      if (result.ok) assert.equal(b64(result.value), expected.invocation, id);
      break;
    }
    case "challenge": {
      const result = approvalDocument.challenge(challengeFields(row.inputs), limits);
      agrees(result, expected.verdict, id);
      if (result.ok) assert.equal(b64(result.value), expected.challenge, id);
      break;
    }
    case "verify_answer": {
      const answer = raw(row.answer);
      const result = await approvalDocument.verifyAnswer(
        raw(row.document), answer, expectedAnswer(row.answer_expected),
      );
      agrees(result, expected.verdict, id);
      if (!result.ok) break;
      assert.equal(result.value.action, expected.facts.action, id);
      assert.equal(result.value.signCount, expected.facts.sign_count, id);
      assert.equal(result.value.backupEligible, expected.facts.backup_eligible, id);
      assert.equal(result.value.backedUp, expected.facts.backed_up, id);
      assert.equal(b64(result.value.documentDigest), expected.facts.digest, id);
      assert.equal(result.value.trust, "not_evaluated", id);
      const label = "#BoundedAuthorityProtocol.ApprovalDocument.AnswerFacts<redacted>";
      assert.equal(inspect(result.value), label, id);
      assert.equal(JSON.stringify(result.value), JSON.stringify(label), id);
      const value = take(approvalDocument.decodeAnswer(answer), id);
      assert.deepEqual(take(approvalDocument.encodeAnswer(value), id), answer, id);
      break;
    }
    default:
      assert.fail(`Unknown corpus surface ${row.surface}`);
    }
  }
});

test("effect statements replay the independent corpus", () => {
  for (const row of unique(load("application-profiles/effect-statement").get("cases.json"))) {
    const { id, expected } = row;
    const input = row.statement_expected;
    const document = raw(row.document);
    const content = raw(row.content);
    const result = effectStatement.verify(document, strUtf8(row.assertion), content, {
      documentDigest: raw(input.document_digest), issuer: input.issuer, audience: input.audience,
      purpose: input.purpose, time: input.time,
      attestor: {
        keyId: input.attestor.key_id, publicKey: raw(input.attestor.public_key),
        validFrom: input.attestor.valid_from, validBefore: input.attestor.valid_before,
      },
    });
    agrees(result, expected.verdict, id);
    if (!result.ok) continue;
    assert.equal(b64(result.value.assertionDigest), expected.assertion_digest, id);
    assert.equal(b64(result.value.documentDigest), expected.document_digest, id);
    assert.equal(result.value.attestorKeyId, expected.key_id, id);
    assert.equal(result.value.trust, "not_evaluated", id);
    const label = "#BoundedAuthorityProtocol.EffectStatement.Facts<redacted>";
    assert.equal(inspect(result.value), label, id);
    assert.equal(JSON.stringify(result.value), JSON.stringify(label), id);
    assert.equal(b64(effectStatement.profileDigest()), expected.profile_digest, id);
    const statement = take(effectStatement.decode(content), id);
    assert.deepEqual(take(effectStatement.encode(statement), id), content, id);
    const grant = take(approvalDocument.decode(document), id).grant;
    assert.equal(b64(take(effectStatement.grantDigest(grant), id)), expected.grant_digest, id);
  }
});
