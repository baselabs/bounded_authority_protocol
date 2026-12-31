import { jcsEncode, strUtf8, typedProject, utf8Str, type Bounds, type Tagged } from "@bounded-authority-protocol/verifier";
import { limit, operation, require, shape, str } from "./wire.js";

// Public typedProject allocates before imposing limits. Bound the projected tree and check the
// caller's native tags before invoking it. The outer request array and operation use two nodes.
export function validateArguments(args: Tagged, bounds: Bounds, root: 0 | 1 = 1): void {
  const depth = limit(bounds, "depth");
  const maxNodes = limit(bounds, "total_nodes");
  let nodes = root === 1 ? 2 : 0;

  function visit(value: Tagged, level: number): void {
    require(level < depth);
    shape(value, value?.t === "null" ? ["t"] : ["t", "v"]);
    nodes += value.t === "null" ? 2 : 3;
    require(nodes <= maxNodes);
    switch (value.t) {
      case "null": break;
      case "bool":
        require(typeof value.v === "boolean");
        break;
      case "int":
        require(Number.isSafeInteger(value.v) && Math.abs(value.v) <= limit(bounds, "integer_magnitude"));
        break;
      case "float":
        require(Number.isFinite(value.v) && Math.abs(value.v) <= limit(bounds, "float_magnitude"));
        break;
      case "string":
        require(value.v instanceof Uint8Array && value.v.length <= limit(bounds, "string_bytes"));
        break;
      case "array":
        require(level + 1 < depth && Array.isArray(value.v) && value.v.length <= limit(bounds, "array_items"));
        for (const child of value.v) visit(child, level + 2);
        break;
      case "object":
        require(level + 1 < depth && value.v instanceof Map && value.v.size <= limit(bounds, "object_members"));
        for (const [key, child] of value.v) {
          const max = limit(bounds, "key_bytes");
          require(typeof key === "string" && key.length <= max);
          const encoded = strUtf8(key);
          require(encoded.length <= max && utf8Str(encoded) === key);
          visit(child, level + 2);
        }
        break;
      default: require(false);
    }
  }

  visit(args, root);
}

export function canonicalRequest(op: string, args: Tagged, bounds: Bounds): Uint8Array {
  operation(op, bounds);
  validateArguments(args, bounds);
  return jcsEncode({ t: "array", v: [str(op), typedProject(args)] }, bounds);
}
