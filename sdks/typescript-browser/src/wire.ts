// SPDX-License-Identifier: Apache-2.0

import {
  assert as require, boundsNew, type Bounds, type MaximaKey, type Result,
} from "@bounded-authority-protocol/verifier";

export type Limits = Readonly<Partial<Record<MaximaKey, number>>>;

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

// The browser API closes failures from native JavaScript operations as well as InvalidError.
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
  return boundsNew(limits);
}

export function limit(b: Bounds, key: MaximaKey): number {
  return b.overrides.get(key) ?? b.maximum[key];
}

export { require };
