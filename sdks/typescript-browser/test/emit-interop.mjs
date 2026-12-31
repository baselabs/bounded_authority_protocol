import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  contentAssertion, publicKeyThumbprintRaw, sha256, strUtf8, utf8Str, v2,
} from "@bounded-authority-protocol/verifier";
import { b64, take } from "./corpus.mjs";

const { delegation, detachedArtifact, jsonDecode, permissionAnswer } = process.argv.includes("--bundle")
  ? await import("../dist/bap-browser-profiles.mjs")
  : await import("../dist/index.js");

const subtle = webcrypto.subtle;
const keys = () => subtle.generateKey("Ed25519", false, ["sign", "verify"]);
const sign = async (key, message) => new Uint8Array(await subtle.sign("Ed25519", key, message));
const raw = async (key) => new Uint8Array(await subtle.exportKey("raw", key));
const publicInput = (input) => Buffer.concat([input.protectedSegment, Buffer.from("."), input.payloadSegment]);

const root = await keys();
const holder = await keys();
const leaf = await keys();
assert.equal(holder.privateKey.extractable, false);
const rootPublicKey = await raw(root.publicKey);
const holderPublicKey = await raw(holder.publicKey);
const leafPublicKey = await raw(leaf.publicKey);

const issuer = "urn:example:browser-interop-issuer";
const audience = "urn:example:browser-interop-service";
const keyId = "browser-interop-root";
const rootGrant = {
  keyId, issuer, grantId: "browser-interop-parent", audiences: [audience, "urn:example:other"],
  issuedAt: 100, notBefore: 100, expiresAt: 500,
  holderThumbprint: b64(publicKeyThumbprintRaw(holderPublicKey)),
  operations: [
    { name: "record.submit", selectors: ["all"] },
    { name: "ba.acp.permission.approve", selectors: [{
      kind: "equals", path: ["selected_option"], value: { t: "string", v: strUtf8("allow-once") },
    }] },
  ],
};
const grantInput = take(v2.grantSigningInput(rootGrant));
const grantCompact = take(v2.assembleCompact(grantInput, await sign(root.privateKey, publicInput(grantInput))));

const invocationId = "123e4567-e89b-42d3-a456-426614174000";
const argumentsJson = '{"output_id":"output:1","lease":"lease:1","fence":12,"ratio":1.0}';
const castArguments = jsonDecode(new TextEncoder().encode(argumentsJson));
const proof = {
  holderPublicKey, grantCompact, invocationId, proofId: "browser-interop-proof",
  issuedAt: 200, nonce: "browser-interop-challenge",
};
const artifactFormat = "example.device-result.v1";
const artifactBytes = strUtf8('{"result":"ok","sequence":7}');
const artifactInput = take(detachedArtifact.proofSigningInput({
  ...proof, operation: "record.submit", castArguments, artifactFormat, artifactBytes,
}));
const artifact = take(detachedArtifact.assembleCompact(artifactInput,
  await sign(holder.privateKey, artifactInput.message)));

const permissionInput = take(permissionAnswer.proofSigningInput({
  ...proof, request: { operation: "record.submit", castArguments, sessionId: "session: opaque" },
  selectedOption: "allow-once",
}));
const answer = take(permissionAnswer.assembleCompact(permissionInput,
  await sign(holder.privateKey, permissionInput.message)));

const delegatedInput = take(delegation.grantSigningInput({
  parentCompact: grantCompact, signerPublicKey: holderPublicKey, issuer, grantId: "browser-interop-leaf",
  audiences: [audience], issuedAt: 180, notBefore: 180, expiresAt: 400,
  holderThumbprint: publicKeyThumbprintRaw(leafPublicKey),
  operations: [{ name: "record.submit", selectors: ["all", {
    kind: "equals", path: ["fence"], value: { t: "int", v: 12 },
  }] }],
}));
const delegated = take(delegation.assembleCompact(delegatedInput,
  await sign(holder.privateKey, delegatedInput.message)));

// The independent verifier also receives normal host trust and current withdrawal evidence.
const rootDigest = sha256(grantCompact);
const withdrawalFormat = "io.bounded-authority/withdrawal-list";
const assertionInput = take(contentAssertion.assertionSigningInput({
  attestorKeyId: keyId, jti: "browser-interop-withdrawal", iss: issuer, aud: audience,
  sub: b64(rootDigest), profile: withdrawalFormat, profileDigest: sha256(strUtf8(withdrawalFormat)),
  contentDigest: take(contentAssertion.contentDigest(rootDigest)),
  gen: 1, prev: new Uint8Array(32), iat: 199, nbf: 199, exp: 250,
}));
const assertion = take(contentAssertion.assembleCompact(assertionInput,
  await sign(root.privateKey, publicInput(assertionInput))));

process.stdout.write(JSON.stringify({
  issuer, audience, keyId, rootPublicKey: b64(rootPublicKey), invocationId, argumentsJson,
  artifactFormat, artifactBytes: b64(artifactBytes),
  artifactDigest: b64(take(detachedArtifact.artifactDigest(artifactBytes))), grant: utf8Str(grantCompact),
  artifact: utf8Str(artifact), answer: utf8Str(answer), delegated: utf8Str(delegated),
  leafThumbprint: b64(publicKeyThumbprintRaw(leafPublicKey)),
  withdrawalContent: b64(rootDigest), withdrawalAssertion: utf8Str(assertion),
}));
