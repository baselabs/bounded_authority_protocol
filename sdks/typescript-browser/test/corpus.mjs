import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { strUtf8 } from "@bounded-authority-protocol/verifier";

const base = new URL(process.env.BAP_BROWSER_CORPUS_ROOT ?? "../../../priv/conformance/", import.meta.url);
const pins = {
  "application-profiles/approval-document": "ca2f0cf3b3fd027daf795ab217e46be0e8c28c123aa9973ea06258071fe33439",
  "application-profiles/approval-document-v2": "e2d1844f6afbffb5c994409fd0b9839645beb4f726eacc550e42c128e7890aa6",
  "application-profiles/effect-statement": "1ef9f348998ccc393a2b430bd68a70e7e4954f07c3a6ab5acc1d1970705040b7",
  "application-profiles/holder-admission": "491294460c7e9b8f9b2d3ed93460e2175e2d430d3fa8ed4dc64e7e07dc22bfb6",
  "application-profiles/host-projection": "bcb89a75b9defb4337290ddffff7c9fe7624b4c1aa7bc2a3d9e5ad960afc07c0",
  "application-profiles/detached-artifact": "537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3",
  "application-profiles/detached-artifact-digests": "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3",
  "application-profiles/permission-answer": "f4200c7c1ac6e679185a4e4a6a0d04e13f5737cdec0fb793edae74ad5c890095",
  "application-profiles/delegated-grant": "6c2d53a00840f362aea7b574ddeb3030b0c52aa8d3b735b7c5e4eb1a719dd7cf",
  "attestation-profiles/budget-window/v1": "f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143",
};
const hash = (value) => createHash("sha256").update(value).digest("hex");
class FloatLexeme {
  constructor(value) { this.value = value; }
}

export function load(path) {
  const dir = new URL(path + "/", base);
  const indexBytes = readFileSync(new URL("index.json", dir));
  assert.equal(hash(indexBytes), pins[path], path);
  const index = JSON.parse(indexBytes);
  const files = new Map();
  for (const entry of index.files) {
    assert.match(entry.path, /^[a-z0-9-]+\.json$/);
    assert.ok(!files.has(entry.path), entry.path);
    const data = readFileSync(new URL(entry.path, dir));
    assert.equal(hash(data), entry.sha256, entry.path);
    if (entry.bytes !== undefined) assert.equal(data.length, entry.bytes, entry.path);
    files.set(entry.path, JSON.parse(data, (_key, value, context) =>
      typeof value === "number" && /[.eE]/.test(context.source) ? new FloatLexeme(value) : value));
  }
  const inventory = ["index.json", ...files.keys()].sort();
  assert.deepEqual(readdirSync(dir).filter((name) => name.endsWith(".json")).sort(), inventory);
  return files;
}

export const raw = (value, encoding = "base64url") => new Uint8Array(Buffer.from(value, encoding));
export const b64 = (value) => Buffer.from(value).toString("base64url");

export function tagged(value) {
  if (value instanceof FloatLexeme) return { t: "float", v: value.value };
  if (value === null) return { t: "null" };
  if (typeof value === "number") return { t: "int", v: value };
  if (typeof value === "boolean") return { t: "bool", v: value };
  if (typeof value === "string") return { t: "string", v: strUtf8(value) };
  if (Array.isArray(value)) return { t: "array", v: value.map(tagged) };
  return { t: "object", v: new Map(Object.entries(value).map(([key, child]) => [key, tagged(child)])) };
}

export function take(result, id) {
  assert.equal(result.ok, true, id);
  return result.value;
}

export function agrees(result, expected, id) {
  assert.equal(result.ok ? "valid" : "invalid", expected, id);
  if (!result.ok) assert.deepEqual(result, { ok: false }, id);
}

export function unique(rows) {
  assert.equal(new Set(rows.map(({ id }) => id)).size, rows.length);
  return rows;
}

export function importSdk() {
  return process.execArgv.includes("--conditions=bap-browser-bundle")
    ? import("../dist/bap-browser-profiles.mjs")
    : import("@baselabs/bap-browser-profiles");
}
