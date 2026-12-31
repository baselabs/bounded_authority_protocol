import {
  base64urlDecode, base64urlEncode, boundsNew, jcsEncode, jsonDecode, sha256, strUtf8,
  utf8Str, type Bounds, type MaximaKey, type Result, type Tagged,
} from "@bounded-authority-protocol/verifier";

const privateMaxima = {
  artifact_bytes: 1_073_741_824,
  response_body_bytes: 16_777_216,
  retention_location_bytes: 8192,
} as const;

export const MAX_ARTIFACT_BYTES = privateMaxima.artifact_bytes;
export type Limits = Readonly<Partial<Record<MaximaKey | keyof typeof privateMaxima, number>>>;

const inspect = Symbol.for("nodejs.util.inspect.custom");

// Named accessors leave claim values out of ordinary browser previews. The private field lets the
// helper validate the original values without invoking an accessor on a caller-constructed object.
class RedactedRecord {
  readonly #fields: object;
  readonly #label: string;

  constructor(fields: object, label: string) {
    this.#fields = fields;
    this.#label = "#BoundedAuthorityProtocol." + label + "<redacted>";
    for (const [key, value] of Object.entries(fields)) {
      Object.defineProperty(this, key, { get: () => value });
    }
    Object.freeze(this);
  }

  [inspect](): string { return this.#label; }
  [Symbol.toPrimitive](): string { return this.#label; }
  toJSON(): string { return this.#label; }

  static fields<T extends object>(value: T): T {
    return #fields in value ? value.#fields as T : value;
  }
}

export function redacted<T extends object>(fields: T, label: string): T {
  return new RedactedRecord(fields, label) as unknown as T;
}

export function redactedFields<T extends object>(record: T): T {
  return RedactedRecord.fields(record);
}

export function require(condition: unknown): asserts condition {
  if (!condition) throw new Error("invalid");
}

export function attempt<T>(fn: () => T): Result<T> {
  try {
    return { ok: true, value: fn() };
  } catch {
    return { ok: false };
  }
}

export function unwrap<T>(value: Result<T>): T {
  require(value.ok);
  return value.value;
}

export function record(value: unknown): asserts value is Record<string, unknown> {
  require(typeof value === "object" && value !== null);
  const prototype = Object.getPrototypeOf(value);
  require(prototype === Object.prototype || prototype === null);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    require(typeof key === "string" && descriptor?.enumerable && "value" in descriptor);
  }
}

export function shape(value: unknown, fields: readonly string[]): void {
  record(value);
  require(Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field)));
}

export function bounds(limits: Limits = {}): Bounds {
  record(limits);
  const shared: Record<string, number> = Object.create(null);
  for (const [name, value] of Object.entries(limits)) {
    if (Object.hasOwn(privateMaxima, name)) {
      const max = privateMaxima[name as keyof typeof privateMaxima];
      require(typeof value === "number" && Number.isSafeInteger(value) && value > 0 && value <= max);
    } else {
      shared[name] = value as number;
    }
  }
  return boundsNew(shared);
}

export function limit(b: Bounds, key: MaximaKey): number {
  return b.overrides.get(key) ?? b.maximum[key];
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (const [index, value] of left.entries()) diff |= value ^ right[index]!;
  return diff === 0;
}

export function bytes(value: unknown, width: number): asserts value is Uint8Array {
  require(value instanceof Uint8Array && value.length === width);
}

export function integer(value: unknown, ceiling: number): asserts value is number {
  require(typeof value === "number" && Number.isSafeInteger(value) &&
    !Object.is(value, -0) && Math.abs(value) <= ceiling);
}

export function text(value: unknown, ceiling: number): asserts value is string {
  require(typeof value === "string" && value.length > 0 && value.length <= ceiling);
  const encoded = strUtf8(value);
  require(encoded.length <= ceiling && utf8Str(encoded) === value);
}

export function operation(value: unknown, b: Bounds): asserts value is string {
  text(value, limit(b, "operation_bytes"));
  require(!/[^\x20-\x7e]/.test(value));
}

export function identifier(value: unknown, b: Bounds): asserts value is string {
  text(value, limit(b, "identifier_bytes"));
  if (!value.includes(":")) return;
  const uri = /^([a-z][a-z0-9+.\-]*):(?:(\/\/)([^/?#]*))?([^#]*)(?:#([^#]*))?$/i.exec(value);
  require(uri && uri[0] === value);
  const [, , hasAuthority, authority, suffix, fragment] = uri;
  const component = /^(?:[a-z0-9._~!$&'()*+,;=:@/?\-]|%[0-9a-f]{2})*$/i;
  require(component.exec(suffix!)?.[0] === suffix &&
    (fragment === undefined || component.exec(fragment)?.[0] === fragment));
  if (hasAuthority === undefined) return;
  const host = /^(?:(?:[a-z0-9._~!$&'()*+,;=:\-]|%[0-9a-f]{2})*@)?(\[[0-9a-f:.]+\]|(?:[a-z0-9._~!$&'()*+,;=\-]|%[0-9a-f]{2})*)(?::[0-9]*)?$/i.exec(authority!);
  require(host && host[0] === authority);
  if (host[1]!.startsWith("[")) {
    // Use the platform solely to validate an IPv6 literal. The signed identifier is untouched.
    require(new URL("http://" + host[1]).hostname.startsWith("["));
  }
}

export function keyId(value: unknown, b: Bounds): asserts value is string {
  text(value, limit(b, "kid_bytes"));
  require(!/[^a-zA-Z0-9._~\-]/.test(value));
}

export function str(value: string): Tagged {
  return { t: "string", v: strUtf8(value) };
}

export function int(value: number): Tagged {
  return { t: "int", v: value };
}

export function obj(fields: Readonly<Record<string, Tagged>>): Tagged {
  return { t: "object", v: new Map(Object.entries(fields)) };
}

export function members(value: Tagged | undefined): ReadonlyMap<string, Tagged> {
  require(value?.t === "object");
  return value.v;
}

export function array(value: Tagged | undefined): readonly Tagged[] {
  require(value?.t === "array");
  return value.v;
}

export function string(value: Tagged | undefined): string {
  require(value?.t === "string");
  return utf8Str(value.v);
}

export function number(value: Tagged | undefined): number {
  require(value?.t === "int");
  return value.v;
}

export function closed(fields: ReadonlyMap<string, Tagged>, keys: readonly string[]): void {
  require(fields.size === keys.length && keys.every((key) => fields.has(key)));
}

export function b64(value: Uint8Array): string {
  return utf8Str(base64urlEncode(value));
}

export function digest(value: Tagged | undefined, b: Bounds, nonzero = false): Uint8Array {
  require(value?.t === "string");
  const raw = base64urlDecode(value.v, Math.min(32, limit(b, "decoded_segment_bytes")));
  bytes(raw, 32);
  require(!nonzero || raw.some((byte) => byte !== 0));
  return raw;
}

// The grant-digest contract scans framing only. Base64url and JSON are separate parsing steps.
export function scan(compact: unknown, b: Bounds): readonly [Uint8Array, Uint8Array, Uint8Array] {
  require(compact instanceof Uint8Array && compact.length <= limit(b, "compact_bytes"));
  const first = compact.indexOf(46);
  const second = compact.indexOf(46, first + 1);
  require(first > 0 && second > first + 1 && second < compact.length - 1 &&
    compact.indexOf(46, second + 1) === -1);
  const max = limit(b, "encoded_segment_bytes");
  require(first <= max && second - first - 1 <= max && compact.length - second - 1 <= max);
  return [compact.subarray(0, first), compact.subarray(first + 1, second), compact.subarray(second + 1)];
}

export function grantDigest(compact: Uint8Array, b: Bounds): Uint8Array {
  scan(compact, b);
  return sha256(compact);
}

export function readSegment(segment: Uint8Array, b: Bounds, canonical = true): Tagged {
  const raw = base64urlDecode(segment, limit(b, "decoded_segment_bytes"));
  const value = jsonDecode(raw, b);
  require(!canonical || equalBytes(raw, jcsEncode(value, b)));
  return value;
}

export function readCompact(compact: Uint8Array, b: Bounds, canonical = true) {
  const [header, payload, signature] = scan(compact, b);
  const rawSignature = base64urlDecode(signature, limit(b, "decoded_segment_bytes"));
  bytes(rawSignature, 64);
  return {
    header: members(readSegment(header, b, canonical)),
    payload: members(readSegment(payload, b, canonical)),
    message: compact.subarray(0, header.length + 1 + payload.length),
    signature: rawSignature,
  };
}

export function frameLength(value: Uint8Array): Uint8Array {
  const length = new Uint8Array(8);
  new DataView(length.buffer).setBigUint64(0, BigInt(value.length));
  return length;
}
