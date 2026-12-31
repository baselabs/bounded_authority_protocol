import {
  jcsEncode, sha256, strUtf8, typedProject, type Bounds, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";
import { validateArguments } from "./request.js";
import {
  MAX_ARTIFACT_BYTES, attempt, b64, bounds, digest, limit, record, require, shape, str, string, text,
  type Limits,
} from "./wire.js";

export type MemberType =
  | "string" | "boolean" | "integer" | "float" | "decimal" | "ciphertext_digest"
  | { readonly timestamp: number }
  | { readonly enum: readonly string[] }
  | { readonly array: MemberType }
  | { readonly object: Members };

export type Members = Readonly<Record<string, { readonly optional: boolean; readonly type: MemberType }>>;

export interface Declaration {
  readonly resource_type: string;
  readonly action: string;
  readonly version: string;
  readonly members: Members;
}

const groups = ["path", "relationships", "attributes", "arguments", "derived"] as const;
const domain = strUtf8("BAP-HOST-PROJECTION\0CIPHERTEXT\0");
const nullValue: Tagged = { t: "null" };

function matches(pattern: RegExp, value: string): boolean {
  return pattern.exec(value)?.[0] === value;
}

function validateType(type: MemberType, b: Bounds, level: number, remaining: number): number {
  require(level <= limit(b, "depth") && remaining > 0);
  remaining--;
  if (typeof type === "string") {
    require(["string", "boolean", "integer", "float", "decimal", "ciphertext_digest"].includes(type));
    return remaining;
  }
  record(type);
  require(Object.keys(type).length === 1);
  if ("timestamp" in type) {
    require(Number.isInteger(type.timestamp) && type.timestamp >= 0 && type.timestamp <= 6);
    return remaining;
  }
  if ("enum" in type) {
    require(Array.isArray(type.enum) && type.enum.length > 0 &&
      type.enum.length <= Math.min(remaining, limit(b, "array_items")));
    for (const value of type.enum) text(value, limit(b, "string_bytes"));
    require(new Set(type.enum).size === type.enum.length);
    return remaining - type.enum.length;
  }
  if ("array" in type) return validateType(type.array, b, level + 1, remaining);
  require("object" in type);
  record(type.object);
  const entries = Object.entries(type.object);
  require(entries.length <= limit(b, "object_members"));
  for (const [name, field] of entries) {
    text(name, limit(b, "key_bytes"));
    shape(field, ["optional", "type"]);
    require(typeof field.optional === "boolean");
    remaining = validateType(field.type, b, level + 1, remaining);
  }
  return remaining;
}

function validate(declaration: Declaration, b: Bounds): void {
  shape(declaration, ["resource_type", "action", "version", "members"]);
  for (const name of [declaration.resource_type, declaration.action]) {
    text(name, limit(b, "string_bytes"));
    require(matches(/^[a-z][a-z0-9_-]*$/, name));
  }
  require(declaration.resource_type.length + declaration.action.length + 1 <= limit(b, "operation_bytes"));
  text(declaration.version, limit(b, "string_bytes"));
  shape(declaration.members, ["environment", ...groups]);
  validateType({ object: declaration.members }, b, 0, limit(b, "total_nodes"));
  const environment = declaration.members.environment!;
  require(!environment.optional && environment.type === "string");
  for (const group of groups) {
    const field = declaration.members[group]!;
    require(!field.optional && typeof field.type === "object" && "object" in field.type);
  }
}

type Budget = { remaining: number };

function projectObject(schema: Members, input: Tagged, b: Bounds, budget: Budget): Map<string, Tagged> {
  require(input.t === "object");
  for (const key of input.v.keys()) require(Object.hasOwn(schema, key));
  const out = new Map<string, Tagged>();
  for (const [key, field] of Object.entries(schema)) {
    const value = input.v.get(key) ?? nullValue;
    if (field.optional && value.t === "null") {
      require(--budget.remaining >= 0);
      out.set(key, nullValue);
    } else {
      out.set(key, projectValue(field.type, value, b, budget));
    }
  }
  return out;
}

function projectValue(type: MemberType, value: Tagged, b: Bounds, budget: Budget): Tagged {
  require(--budget.remaining >= 0);
  if (typeof type === "object") {
    if ("object" in type) return { t: "object", v: projectObject(type.object, value, b, budget) };
    if ("array" in type) {
      require(value.t === "array");
      return { t: "array", v: value.v.map((item) => projectValue(type.array, item, b, budget)) };
    }
    const label = string(value);
    if ("enum" in type) {
      require(type.enum.includes(label));
    } else {
      require(matches(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$/, label));
      require(label.length === (type.timestamp === 0 ? 20 : 21 + type.timestamp));
      require(new Date(label).toISOString().slice(0, 19) === label.slice(0, 19));
    }
    return value;
  }

  if (type === "decimal") {
    const number = string(value);
    require(number !== "-0" && matches(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?$/, number));
  } else if (type === "ciphertext_digest") {
    require(value.t === "string" && value.v.length <= limit(b, "encoded_segment_bytes"));
    digest(value, b, true);
  } else {
    require(value.t === (type === "integer" ? "int" : type === "boolean" ? "bool" : type));
  }
  return value;
}

export function validateDeclaration(declaration: Declaration, limits: Limits = {}): Result<true> {
  return attempt(() => {
    validate(declaration, bounds(limits));
    return true;
  });
}

export function project(declaration: Declaration, input: Tagged, limits: Limits = {}): Result<Tagged> {
  return attempt(() => {
    const b = bounds(limits);
    validate(declaration, b);
    validateArguments(input, b, 0);
    const values = projectObject(declaration.members, input, b, { remaining: limit(b, "total_nodes") - 4 });
    require(string(values.get("environment")) !== "");
    values.set("resource_type", str(declaration.resource_type));
    values.set("action", str(declaration.action));
    values.set("version", str(declaration.version));
    const projected: Tagged = { t: "object", v: values };
    encode(projected, b);
    return projected;
  });
}

function encode(projected: Tagged, b: Bounds): Uint8Array {
  validateArguments(projected, b, 0);
  return jcsEncode(typedProject(projected), b);
}

export function canonicalBytes(projected: Tagged, limits: Limits = {}): Result<Uint8Array> {
  return attempt(() => encode(projected, bounds(limits)));
}

export function ciphertextDigest(ciphertext: Uint8Array, limits: Limits = {}): Result<string> {
  return attempt(() => {
    bounds(limits);
    const maximum = limits.artifact_bytes ?? MAX_ARTIFACT_BYTES;
    require(ciphertext instanceof Uint8Array && ciphertext.length > 0 && ciphertext.length <= maximum);
    const raw = sha256(domain, ciphertext);
    require(raw.some((byte) => byte !== 0));
    return b64(raw);
  });
}
