import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const bundle = new URL("../dist/bap-browser-profiles.mjs", import.meta.url);
const notices = new URL("../dist/bap-browser-profiles.LICENSES.txt", import.meta.url);

test("prepare emits a standalone ESM bundle with the profile exports", async () => {
  const source = ts.createSourceFile("bundle.mjs", readFileSync(bundle, "utf8"), ts.ScriptTarget.ES2022, true);
  assert.deepEqual(source.parseDiagnostics, []);
  const nodeGlobals = new Set(["Buffer", "process", "require"]);
  const globalObjects = new Set(["global", "globalThis", "self", "window"]);

  function check(node) {
    assert.ok(!ts.isImportDeclaration(node), "unexpected import");
    assert.ok(!ts.isExportDeclaration(node) || !node.moduleSpecifier, "unexpected re-export from a module");
    assert.notEqual(node.kind, ts.SyntaxKind.ImportKeyword, "unexpected dynamic import");
    const parent = node.parent;
    if (ts.isIdentifier(node) && nodeGlobals.has(node.text)) {
      if (ts.isPropertyAccessExpression(parent) && parent.name === node) {
        assert.ok(!globalObjects.has(parent.expression.getText(source)), `unexpected Node global ${node.text}`);
      } else {
        // Noble's hash classes define and call an ordinary method named process.
        assert.ok(ts.isMethodDeclaration(parent) && parent.name === node, `unexpected Node global ${node.text}`);
      }
    }
    if (ts.isStringLiteralLike(node)) {
      assert.ok(!node.text.startsWith("node:"), `unexpected Node specifier ${node.text}`);
      if (nodeGlobals.has(node.text) && ts.isElementAccessExpression(parent) && parent.argumentExpression === node) {
        assert.ok(!globalObjects.has(parent.expression.getText(source)), `unexpected Node global ${node.text}`);
      }
    }
    ts.forEachChild(node, check);
  }

  check(source);
  const sdk = await import(bundle.href);
  assert.deepEqual(Object.keys(sdk), [
    "approvalDocument", "approvalDocumentV2", "base64urlDecode", "base64urlEncode", "boundsNew", "budgetAssertion", "budgetWindow",
    "checkOfflineChain", "countOfflineEntries", "delegation", "detachedArtifact", "effectStatement", "encodeOfflineAnchoredExport", "encodeOfflineConsumptionEntry", "evidenceArchive", "holderAdmission", "hostProjection",
    "jsonDecode", "offlineGrant", "permissionAnswer", "publicKeyThumbprintRaw", "queryProjection", "requestDigest",
    "sessionBounds", "signedResponse", "strUtf8", "toolCallArtifact", "utf8Str", "v2", "v3", "verifyOfflineAnchoredExport", "verifyStrict",
  ]);
  assert.deepEqual(Object.keys(sdk.detachedArtifact).sort(), [
    "artifactDigest", "artifactDigestFinal", "artifactDigestInit", "artifactDigestUpdate", "assembleCompact",
    "checkEnvelope", "checkRequest", "classifyRequest", "consumptionRecord", "decodeProof",
    "ingestionReferenceDigest", "proofSigningInput", "recoveryFingerprint", "recoveryFingerprintForFacts", "verifyHolder",
  ]);
  assert.deepEqual(Object.keys(sdk.hostProjection).sort(), ["canonicalBytes", "ciphertextDigest", "project", "validateDeclaration"]);
});

test("the bundle and full dependency notices reproduce the bytes emitted by prepare", () => {
  const preparedBundle = readFileSync(bundle);
  const preparedNotices = readFileSync(notices);
  const script = fileURLToPath(new URL("../bundle.mjs", import.meta.url));
  execFileSync(process.execPath, [script], { stdio: "inherit" });
  assert.deepEqual(readFileSync(bundle), preparedBundle);
  assert.deepEqual(readFileSync(notices), preparedNotices);

  const readDependency = (name, file) => readFileSync(
    new URL(`../node_modules/${name}/${file}`, import.meta.url), "utf8",
  ).replaceAll("\r\n", "\n").trimEnd();
  const verifier = "@bounded-authority-protocol/verifier";
  const text = preparedNotices.toString("utf8");
  // The portable bundle includes Ed25519, P-256 and hash implementations.
  for (const name of [verifier, "@noble/curves", "@noble/ed25519", "@noble/hashes"]) {
    const { version, license } = JSON.parse(readDependency(name, "package.json"));
    assert.ok(text.includes(`${name}@${version} (${license})\n\nLICENSE\n${readDependency(name, "LICENSE")}`), name);
  }
  assert.ok(text.includes(readDependency(verifier, "NOTICE")));
});
