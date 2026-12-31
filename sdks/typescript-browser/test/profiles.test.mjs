import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { inspect } from "node:util";
import { BACKEND_ID, sha256, strUtf8, utf8Str, verifyStrict } from "@bounded-authority-protocol/verifier";
import { budgetWindow, delegation, detachedArtifact, hostProjection, permissionAnswer } from "@baselabs/bap-browser-profiles";
import { parseLink } from "../dist/delegation.js";
import { canonicalRequest } from "../dist/request.js";
import { parseProof } from "../dist/proof.js";
import { attempt, bounds, number, string } from "../dist/wire.js";
import { agrees, b64, load, raw, tagged, take, unique } from "./corpus.mjs";

const exact = (result, compact, id) => assert.equal(utf8Str(take(result, id)), compact, id);
const request = (r) => ({
  operation: r.operation, sessionId: r.session_id, castArguments: tagged(r.cast_arguments),
});
const proofFields = (parsed, grant) => ({
  holderPublicKey: parsed.publicKey,
  grantCompact: strUtf8(grant),
  proofId: string(parsed.payload.get("jti")),
  invocationId: string(parsed.payload.get("ba_inv")),
  issuedAt: number(parsed.payload.get("iat")),
  nonce: parsed.payload.has("nonce") ? string(parsed.payload.get("nonce")) : null,
});

test("published primitives resolve the selected runtime backend", () => {
  assert.equal(BACKEND_ID, process.execArgv.includes("--conditions=bap-portable") ? "portable" : "node");
});

test("detached artifact matches independent raw digest and exact producer bytes", () => {
  const files = load("application-profiles/detached-artifact");
  const profile = files.get("profile.json");
  const digests = unique(files.get("digest-cases.json"));
  assert.equal(digests.length, 6);
  for (const row of digests) {
    const result = detachedArtifact.artifactDigest(raw(row.input.artifact_base64, "base64"), row.input.bounds);
    agrees(result, row.expected.verdict, row.id);
    if (result.ok) assert.equal(b64(result.value), row.expected.digest, row.id);
  }

  const cases = unique([...files.get("proof-cases.json"), ...files.get("proof-edge-cases.json")]);
  assert.equal(cases.length, 112);
  let produced = 0;
  for (const row of cases) {
    const parsed = attempt(() => parseProof(strUtf8(row.compact), "ba+artifact-proof", bounds(row.bounds)));
    agrees(parsed, row.expected.decode, row.id);
    if (row.expected.verify !== "valid") continue;
    const p = take(parsed, row.id);
    const expected = { ...profile.expected, ...row.expected_overrides };
    const proof = {
      ...proofFields(p, row.grant_compact ?? profile.grant_compact),
      operation: expected.operation,
      castArguments: tagged(expected.cast_arguments),
      artifactFormat: expected.artifact_format,
      artifactBytes: raw(profile.artifact_base64, "base64"),
    };
    const input = take(detachedArtifact.proofSigningInput(proof, row.bounds), row.id);
    exact(detachedArtifact.assembleCompact(input, p.signature), row.compact, row.id);
    produced++;
  }
  assert.equal(produced, 22);
});

test("detached artifact reproduces signed arrivals from the recovery and ingestion corpus", () => {
  const files = load("application-profiles/detached-artifact-digests");
  const arrivals = unique([...files.get("arrivals-1.json"), ...files.get("arrivals-2.json")]);
  assert.equal(arrivals.length, 31);
  for (const row of arrivals) {
    const p = parseProof(strUtf8(row.proof_compact), "ba+artifact-proof", bounds());
    const artifactBytes = raw(row.artifact_base64url);
    assert.equal(b64(take(detachedArtifact.artifactDigest(artifactBytes))), row.expected.artifact_digest, row.id);
    const input = take(detachedArtifact.proofSigningInput({
      ...proofFields(p, row.grant_compact),
      operation: row.expected.operation,
      castArguments: tagged(row.expected.cast_arguments),
      artifactFormat: row.expected.artifact_format,
      artifactBytes,
    }), row.id);
    exact(detachedArtifact.assembleCompact(input, p.signature), row.proof_compact, row.id);
  }
});

test("host projection matches complete canonical context and ciphertext digests", () => {
  const rows = unique(load("application-profiles/host-projection").get("cases.json"));
  assert.equal(rows.length, 28);
  for (const row of rows) {
    if (row.surface === "ciphertext") {
      const result = hostProjection.ciphertextDigest(raw(row.hex, "hex"), { artifact_bytes: row.limit });
      agrees(result, row.expected.verdict, row.id);
      if (result.ok) assert.equal(result.value, row.expected.digest, row.id);
      continue;
    }

    const projection = hostProjection.project(row.declaration, tagged(row.members));
    agrees(projection, row.expected.verdict, row.id);
    if (!projection.ok) continue;
    const bytes = take(hostProjection.canonicalBytes(projection.value), row.id);
    assert.equal(b64(bytes), row.expected.bytes, row.id);

    const operation = row.declaration.resource_type + "." + row.declaration.action;
    for (const [major, expected] of Object.entries(row.expected.request_digests)) {
      const canonical = canonicalRequest(operation, projection.value, bounds());
      assert.equal(b64(sha256(strUtf8("BAP" + major + "-REQUEST\0"), canonical)), expected, row.id);
    }
  }
});

test("holder admission vectors exercise browser Ed25519 verification and detached proof assembly", () => {
  const rows = load("application-profiles/holder-admission").get("cases.json");
  assert.equal(rows.length, 133);
  let signatures = 0;
  let assembled = 0;

  for (const row of rows) {
    if (row.major === 3) continue;
    const id = [row.major, row.binding, row.id].join("/");
    const [grantHeader, grantPayload, grantSignature] = row.grant;
    const [proofHeader, proofPayload, proofSignature] = row.proof;
    const { jwk } = JSON.parse(utf8Str(raw(proofHeader)));
    assert.equal(verifyStrict(strUtf8(grantHeader + "." + grantPayload), raw(grantSignature),
      Uint8Array.from(row.keys.issuer_raw)), row.id !== "bad-grant-signature", id);
    assert.equal(verifyStrict(strUtf8(proofHeader + "." + proofPayload), raw(proofSignature),
      raw(jwk.x)), row.id !== "bad-proof-signature", id);
    signatures += 2;

    if (row.binding !== "artifact" || row.expected.combined !== "valid") continue;
    const proof = row.proof.join(".");
    const grant = row.grant.join(".");
    const parsed = parseProof(strUtf8(proof), "ba+artifact-proof", bounds());
    const artifactBytes = strUtf8('{"arguments":{"quantity":3},"name":"update"}');
    const input = take(detachedArtifact.proofSigningInput({
      ...proofFields(parsed, grant),
      operation: row.invocation.operation,
      castArguments: tagged(row.invocation.cast_arguments),
      artifactBytes,
      artifactFormat: row.holder.artifact_format,
    }), id);
    exact(detachedArtifact.assembleCompact(input, parsed.signature), proof, id);
    assembled++;
  }

  assert.equal(signatures, 198);
  assert.equal(assembled, 7);
});

test("permission answer matches independent R, bounds, and exact producer bytes", () => {
  const files = load("application-profiles/permission-answer");
  const profile = files.get("profile.json");
  const digestCases = unique(files.get("digest-cases.json"));
  assert.equal(digestCases.length, 19);
  for (const row of digestCases) {
    const value = request(row.request);
    assert.equal(b64(take(permissionAnswer.requestDigest(value), row.id)), row.digest, row.id);
    if (row.projection_limit === undefined) continue;
    const limits = { jcs_bytes: row.projection_limit };
    const proof = {
      holderPublicKey: raw(profile.holder_public_key),
      grantCompact: strUtf8(profile.grant_compact),
      proofId: "urn:example:projection-boundary",
      invocationId: profile.expected.invocation_id,
      issuedAt: profile.expected.evaluation_time,
      nonce: null,
      request: value,
      selectedOption: "allow",
    };
    assert.ok(permissionAnswer.proofSigningInput(proof).ok, row.id);
    assert.equal(b64(take(permissionAnswer.requestDigest(value, limits), row.id)), row.digest, row.id);
    assert.deepEqual(permissionAnswer.proofSigningInput(proof, limits), { ok: false }, row.id);
  }

  const cases = unique([...files].filter(([name]) => name.startsWith("proof-cases-"))
    .flatMap(([, rows]) => rows));
  assert.equal(cases.length, 96);
  let produced = 0;
  for (const row of cases) {
    const parsed = attempt(() => parseProof(strUtf8(row.compact), "ba+permission-answer-proof", bounds()));
    agrees(parsed, row.expected.decode, row.id);
    if (!row.producer) continue;
    const p = take(parsed, row.id);
    const expected = { ...profile.expected, ...row.expected_overrides };
    const input = take(permissionAnswer.proofSigningInput({
      ...proofFields(p, row.grant_compact ?? profile.grant_compact),
      request: request(expected.request),
      selectedOption: row.selected_option ?? "allow",
    }), row.id);
    exact(permissionAnswer.assembleCompact(input, p.signature), row.compact, row.id);
    produced++;
  }
  assert.equal(produced, 9);
});

function selector(value) {
  return {
    kind: value.kind,
    ...(value.path === undefined ? {} : { path: value.path }),
    ...(value.value === undefined ? {} : { value: tagged(value.value) }),
    ...(value.values === undefined ? {} : { values: value.values.map(tagged) }),
  };
}

function linkInput(parent, child, parsed) {
  const payload = JSON.parse(utf8Str(raw(child.split(".")[1])));
  return {
    parentCompact: strUtf8(parent),
    signerPublicKey: parsed.publicKey,
    issuer: payload.iss,
    grantId: payload.jti,
    audiences: Array.isArray(payload.aud) ? payload.aud : [payload.aud],
    issuedAt: payload.iat,
    notBefore: payload.nbf,
    expiresAt: payload.exp,
    holderThumbprint: raw(payload.cnf.jkt),
    operations: payload.operations.map(({ name, selectors }) => ({ name, selectors: selectors.map(selector) })),
  };
}

test("delegation executes independent depth-one wire, attenuation, and signature cases", () => {
  const files = load("application-profiles/delegated-grant");
  const cases = unique(files.get("cases.json"));
  const wire = unique(files.get("decode.json"));
  assert.equal(wire.length, 31);
  assert.equal(cases.length, 51);
  for (const row of wire) {
    const result = attempt(() => parseLink(strUtf8(row.compact), bounds()));
    assert.equal(result.ok, row.decode && row.id !== "depth-16", row.id);
  }
  const linkCases = new Map([
    ["online-depth-one", true], ["extra-operation", false], ["dropped-selector", false],
    ["longer-exp", false], ["earlier-nbf", false], ["extra-audience", false],
    ["deeper", false], ["wrong-parent", false], ["added-offline", false], ["wrong-version", false],
    ["unknown", false], ["negative-depth", false], ["depth-over", false], ["reordered", true],
    ["duplicated", true], ["narrowing", true], ["wrong-parent-holder", false], ["tampered-link", false],
    ["offline-depth-one", false], ["root-as-link", false], ["link-as-root", false],
  ]);
  for (const [id, valid] of linkCases) {
    const row = cases.find((r) => r.id === id);
    assert.ok(row, id);
    const [parent, child] = row.grants;
    const parsed = attempt(() => parseLink(strUtf8(child), bounds()));
    let result = { ok: false };
    if (parsed.ok) {
      const input = delegation.grantSigningInput(linkInput(parent, child, parsed.value));
      if (input.ok) result = delegation.assembleCompact(input.value, parsed.value.signature);
    }
    assert.equal(result.ok, valid, id);
    if (valid) exact(result, child, id);
  }
  const [parent, child] = cases.find((r) => r.id === "online-depth-one").grants;
  const base = linkInput(parent, child, take(attempt(() => parseLink(strUtf8(child), bounds())), "issuer"));
  assert.equal(delegation.grantSigningInput(base).ok, true, "issuer control");
  assert.deepEqual(delegation.grantSigningInput({ ...base, issuer: base.issuer + "-other" }), { ok: false });
});

function budgetExpected(profile, row) {
  const overrides = row.expected_overrides ?? {};
  const value = { ...profile.expected, ...overrides };
  const key = profile.attestors[row.attestor ?? "primary"];
  const before = overrides.attestor_valid_before ?? key.valid_before;
  return {
    attestor: {
      keyId: overrides.attestor_key_id ?? key.key_id,
      publicKey: raw(overrides.attestor_public_key ?? key.public_key),
      validFrom: overrides.attestor_valid_from ?? key.valid_from,
      validBefore: before === "unbounded" ? null : before,
    },
    issuer: value.issuer, audience: value.audience, budget: value.budget, unit: value.unit,
    grantDigest: raw(value.grant_digest), minSeq: value.min_seq, maxAge: value.max_age,
    now: value.now, bounds: row.bounds ?? {},
  };
}

test("budget window executes independent decode, verify, headroom, and digest cases", () => {
  const files = load("attestation-profiles/budget-window/v1");
  const profile = files.get("profile.json");
  const attestation = unique([...files].filter(([name]) => name.startsWith("attestation-"))
    .flatMap(([, rows]) => rows));
  assert.equal(attestation.length, 150);
  for (const row of attestation) {
    const compact = strUtf8(row.compact);
    const decoded = budgetWindow.decodeAttestation(compact, row.bounds);
    agrees(decoded, row.expected.decode, row.id);
    const digest = budgetWindow.attestationDigest(compact, row.bounds);
    agrees(digest, row.expected.decode, row.id);
    if (digest.ok) {
      assert.equal(Buffer.from(digest.value).toString("hex"), createHash("sha256").update(compact).digest("hex"), row.id);
      assert.equal(decoded.value.verification, "not_evaluated", row.id);
    }
    const verified = budgetWindow.verifyAttestation(compact, budgetExpected(profile, row));
    agrees(verified, row.expected.verify, row.id);
    if (verified.ok) {
      const facts = verified.value;
      assert.deepEqual(facts.digest, digest.value, row.id);
      assert.equal(facts.verification, "signature_and_window", row.id);
      assert.equal(facts.trust, "not_evaluated", row.id);
      assert.match(inspect(facts), /<redacted>/, row.id);
      assert.deepEqual(Object.keys(facts), [], row.id);
      assert.equal(typeof Object.getOwnPropertyDescriptor(facts, "iss").get, "function", row.id);
      assert.equal(Object.hasOwn(facts, "authorization"), false, row.id);
    }
  }
  assert.deepEqual(budgetWindow.grantDigest(strUtf8("a.b.c"), {
    artifact_bytes: 8, response_body_bytes: 16, retention_location_bytes: 32,
  }), budgetWindow.grantDigest(strUtf8("a.b.c")));
  assert.deepEqual(budgetWindow.grantDigest(strUtf8("a.b.c"), { response_body_bytes: 0 }), { ok: false });
  const grantCases = unique(files.get("grant-digest-cases.json"));
  assert.equal(grantCases.length, 10);
  for (const row of grantCases) {
    const compact = row.input.grant === undefined ? row.input.compact : profile.grants[row.input.grant].grant;
    const result = budgetWindow.grantDigest(strUtf8(compact), row.input.bounds);
    agrees(result, row.expected.verdict, row.id);
    if (result.ok) assert.equal(b64(result.value), row.expected.digest, row.id);
    const major = row.expected.equals_proof_ath_of;
    if (major !== undefined) {
      const [, payload] = profile.grants[major].proof.split(".");
      assert.equal(b64(result.value), JSON.parse(utf8Str(raw(payload))).ath, row.id);
    }
  }
  const headroom = unique(files.get("headroom-cases.json"));
  assert.equal(headroom.length, 18);
  for (const row of headroom) {
    const compact = strUtf8(row.attestation);
    const facts = take(row.use_decoded ? budgetWindow.decodeAttestation(compact) :
      budgetWindow.verifyAttestation(compact, budgetExpected(profile, row)), row.id);
    const overrides = { ...row.facts_overrides };
    if (Object.hasOwn(overrides, "digest")) overrides.digest = raw(overrides.digest);
    const input = Object.keys(overrides).length ? {
      ...Object.fromEntries(Object.getOwnPropertyNames(facts).map((key) => [key, facts[key]])),
      ...overrides,
    } : facts;
    const expected = row.expected.verdict === "ok" ? { ok: true, value: row.expected.headroom } :
      { ok: false, error: "exceeded" };
    assert.deepEqual(budgetWindow.allotmentHeadroom(input, row.draw), expected, row.id);
  }
});

test("assembly preserves snapshots and fails closed on forgery, wrong signature, and S1 defects", () => {
  const files = load("application-profiles/detached-artifact");
  const profile = files.get("profile.json");
  const row = files.get("proof-cases.json").find(({ id }) => id === "valid");
  const p = parseProof(strUtf8(row.compact), "ba+artifact-proof", bounds());
  const proof = {
    ...proofFields(p, profile.grant_compact),
    operation: profile.expected.operation,
    castArguments: tagged(profile.expected.cast_arguments),
    artifactFormat: profile.expected.artifact_format,
    artifactBytes: raw(profile.artifact_base64, "base64"),
  };
  const input = take(detachedArtifact.proofSigningInput(proof));
  proof.holderPublicKey.fill(0);
  proof.grantCompact.fill(0);
  proof.artifactBytes.fill(0);
  const changed = input.message;
  changed.fill(0);
  exact(detachedArtifact.assembleCompact(input, p.signature), row.compact, row.id);

  const invalid = { ok: false };
  assert.deepEqual(detachedArtifact.assembleCompact({ profile: input.profile, message: input.message }, p.signature), invalid);
  assert.deepEqual(detachedArtifact.assembleCompact(Object.create(Object.getPrototypeOf(input)), p.signature), invalid);
  assert.throws(() => new input.constructor(Symbol(), input.profile, input.message, p.publicKey, () => {}));
  assert.deepEqual(permissionAnswer.assembleCompact(input, p.signature), invalid);
  const smallR = p.signature.slice();
  smallR.fill(0, 0, 32);
  smallR[0] = 1;
  const noncanonicalR = p.signature.slice();
  noncanonicalR.fill(0xff, 0, 32);
  const largeS = p.signature.slice();
  largeS.fill(0xff, 32);
  const tampered = p.signature.slice();
  tampered[40] ^= 1;
  for (const sig of [smallR, noncanonicalR, largeS, tampered, p.signature.slice(1)]) {
    assert.deepEqual(detachedArtifact.assembleCompact(input, sig), invalid);
  }
  assert.deepEqual(detachedArtifact.artifactDigest(new Uint8Array(1), { artifact_bytes: 0 }), invalid);
  assert.deepEqual(detachedArtifact.artifactDigest(new Uint8Array(1), { artifact_bytes: 1_073_741_825 }), invalid);
  assert.deepEqual(detachedArtifact.artifactDigest(new Uint8Array(1), { unknown: 3 }), invalid);
});
