// SPDX-License-Identifier: Apache-2.0

import { hostProjection as verifier, type Bounds, type Result, type Tagged } from "@bounded-authority-protocol/verifier";
import { validateArguments } from "./request.js";
import { attempt, bounds, limit, record, require, shape, unwrap, type Limits } from "./wire.js";

export type MemberType = verifier.MemberType;
export type Members = verifier.Members;

export interface Declaration extends Omit<verifier.Declaration, "resourceType"> {
  readonly resource_type: string;
}

function declaration(value: Declaration, b: Bounds): verifier.Declaration {
  shape(value, ["resource_type", "action", "version", "members"]);
  // Keep the browser declaration's plain data requirement before the verifier reads its fields.
  let remaining = limit(b, "total_nodes");
  function checkType(type: MemberType, depth: number): void {
    require(--remaining >= 0 && depth <= limit(b, "depth"));
    if (typeof type === "string") return;
    record(type);
    if ("array" in type) checkType(type.array, depth + 1);
    if ("object" in type) checkMembers(type.object, depth);
  }
  function checkMembers(members: Members, depth: number): void {
    record(members);
    require(Object.keys(members).length <= limit(b, "object_members"));
    for (const field of Object.values(members)) {
      shape(field, ["optional", "type"]);
      checkType(field.type, depth + 1);
    }
  }
  checkMembers(value.members, 0);
  const { resource_type, ...fields } = value;
  return { ...fields, resourceType: resource_type };
}

export function validateDeclaration(value: Declaration, limits?: Limits): Result<true> {
  return attempt(() => {
    const b = bounds(limits);
    unwrap(verifier.validateDeclaration(declaration(value, b), b));
    return true;
  });
}

export function project(value: Declaration, input: Tagged, limits?: Limits): Result<Tagged> {
  return attempt(() => {
    const b = bounds(limits);
    validateArguments(input, b, 0);
    return unwrap(verifier.project(declaration(value, b), input, b));
  });
}

export function canonicalBytes(projected: Tagged, limits?: Limits): Result<Uint8Array> {
  return attempt(() => {
    const b = bounds(limits);
    validateArguments(projected, b, 0);
    return unwrap(verifier.canonicalBytes(projected, b));
  });
}

export function ciphertextDigest(ciphertext: Uint8Array, limits?: Limits): Result<string> {
  return attempt(() => unwrap(verifier.ciphertextDigest(ciphertext, bounds(limits))));
}
