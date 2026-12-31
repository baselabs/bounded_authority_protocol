"""Independent query-table model and corpus builder.

Only the explicitly supplied independent digest reference may be imported.
No verifier/SDK/framework implementation supplies expected values. The built-in
inputs are constructed table cases, never observations from a query engine.
"""
from __future__ import annotations
import argparse
import base64
import copy
from decimal import Decimal, InvalidOperation
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import shutil
import sys

FORMAT = "io.bounded-authority/query-projection"
QUERY_FIELDS = {"resource", "field", "arguments", "filter", "selections", "sort", "page"}
NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
METADATA_BYTES = 1_048_576
SAVED_FILE_BYTES = 65_536
CHUNK = 2048

class Invalid(ValueError):
    pass
class ConstructionRefusal(ValueError):
    pass

def need(condition, reason):
    if not condition:
        raise Invalid(reason)

def closed(value, fields):
    need(type(value) is dict and set(value) == set(fields), "closed members")

def text(value):
    need(type(value) is str, "string runtime kind")
    try:
        return value.encode("utf-8")
    except UnicodeError:
        raise Invalid("invalid Unicode") from None

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("duplicate metadata member")
        result[key] = value
    return result

def metadata(path):
    raw = path.read_bytes()
    need(len(raw) <= METADATA_BYTES, "trusted metadata file size")
    return json.loads(raw, object_pairs_hook=unique_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(Invalid("metadata nonfinite")))

def metadata_bytes(value):
    # Ordinary trusted metadata, not the normative JCS artifact encoding.
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def chunks(raw):
    return [raw[i:i + CHUNK].hex() for i in range(0, len(raw), CHUNK)]

class RawJson:
    """Bound before recursion/allocation; preserve lexical integer/float kinds.

    This parser is for actual artifact bytes, not trusted corpus metadata.
    It deliberately does not import item4's binding-local noncharacter ban.
    """
    def __init__(self, raw, limits):
        need(type(raw) is bytes and len(raw) <= limits["json_bytes"], "raw byte bound")
        try:
            self.source = raw.decode("utf-8")
        except UnicodeError:
            raise Invalid("raw UTF-8") from None
        self.at = 0
        self.nodes = 0
        self.limits = limits

    def space(self):
        while self.at < len(self.source) and self.source[self.at] in " \r\n\t":
            self.at += 1

    def take(self, token):
        need(self.source.startswith(token, self.at), "JSON token")
        self.at += len(token)

    def string(self, maximum):
        need(self.at < len(self.source) and self.source[self.at] == '"', "JSON string")
        try:
            value, self.at = json.decoder.scanstring(self.source, self.at + 1, True)
        except (ValueError, UnicodeError):
            raise Invalid("JSON string encoding") from None
        need(len(text(value)) <= maximum, "raw string/key byte bound")
        return value

    def value(self, depth):
        self.space()
        self.nodes += 1
        need(self.nodes <= self.limits["total_nodes"], "raw node bound")
        need(self.at < len(self.source), "JSON EOF")
        token = self.source[self.at]
        container = token in "[{"
        need(depth < self.limits["depth"] if container else depth <= self.limits["depth"], "raw depth bound")
        if token == '"':
            return self.string(self.limits["string_bytes"])
        if token in "[{":
            self.at += 1
            result = [] if token == "[" else {}
            end = "]" if token == "[" else "}"
            maximum = self.limits["array_items" if token == "[" else "object_members"]
            self.space()
            if self.at < len(self.source) and self.source[self.at] == end:
                self.at += 1
                return result
            while True:
                need(len(result) < maximum, "raw collection count")
                self.space()
                if token == "{":
                    key = self.string(self.limits["key_bytes"])
                    need(key not in result, "raw duplicate member")
                    self.space()
                    self.take(":")
                    result[key] = self.value(depth + 1)
                else:
                    result.append(self.value(depth + 1))
                self.space()
                need(self.at < len(self.source), "JSON container EOF")
                delimiter = self.source[self.at]
                self.at += 1
                if delimiter == end:
                    return result
                need(delimiter == ",", "JSON delimiter")
        for spelling, result in (("null", None), ("true", True), ("false", False)):
            if self.source.startswith(spelling, self.at):
                self.at += len(spelling)
                return result
        match = NUMBER.match(self.source, self.at)
        need(match is not None, "JSON number/token")
        literal = match.group()
        self.at = match.end()
        need(len(literal) <= self.limits["number_lexeme_bytes"], "number lexeme byte bound")
        floating = any(c in literal for c in ".eE")
        maximum = self.limits["float_magnitude" if floating else "integer_magnitude"]
        try:
            exact = Decimal(literal)
            need(exact.is_finite() and exact.copy_abs() <= Decimal(maximum), "exact raw magnitude")
            value = float(literal) if floating else int(literal)
        except (ValueError, OverflowError, InvalidOperation):
            raise Invalid("raw number conversion") from None
        need(not floating or (math.isfinite(value) and abs(value) <= maximum), "binary64 magnitude")
        return value

    def parse(self):
        result = self.value(0)
        self.space()
        need(self.at == len(self.source), "trailing JSON data")
        return result

class Budget:
    """Semantic source tree before normalization, not metadata DTO wrappers."""
    def __init__(self, limits):
        self.limits, self.nodes = limits, 0

    def node(self, depth, kind, count=None):
        self.nodes += 1
        need(self.nodes <= self.limits["total_nodes"], "source node bound")
        container = kind in ("array", "object")
        need(depth < self.limits["depth"] if container else depth <= self.limits["depth"], "source depth bound")
        if container:
            need(count <= self.limits["array_items" if kind == "array" else "object_members"], "source collection bound")

    def string(self, value, depth):
        self.node(depth, "scalar")
        need(len(text(value)) <= self.limits["string_bytes"], "source string bound")
        return value

    def key(self, value):
        need(len(text(value)) <= self.limits["key_bytes"], "source key bound")

class Model:
    def __init__(self, independent, node, bounds):
        need(type(bounds) is dict, "bounds object")
        remaining = dict(bounds)
        location = remaining.pop("retention_location_bytes", 8192)
        need(type(location) is int and 0 < location <= 8192, "retention bound")
        # Additive current bound from spec/bap-detached-artifact.md; the
        # independent recovery helper predates this unrelated bound.
        self.ref, self.node, self.bounds = independent, node, independent.limits(remaining)
        self.bounds["retention_location_bytes"] = location

    def tree(self, value):
        try:
            self.ref.validate_tree(value, self.bounds)
        except (TypeError, ValueError, UnicodeError, RecursionError):
            raise Invalid("native/transformed tree bounds") from None

    def key(self, value):
        self.tree(value)
        projected = self.ref.typed(value)
        self.tree(projected)
        encoded = self.node.encode(projected)
        need(len(encoded) <= self.bounds["jcs_bytes"], "typed key JCS bytes")
        return encoded

    def order(self, values, deduplicate):
        keyed = sorted((self.key(value), ordinal, value) for ordinal, value in enumerate(values))
        output, previous = [], None
        for key, _, value in keyed:
            if not deduplicate or key != previous:
                output.append(value)
            previous = key
        return output

    def ordered(self, values, strict):
        keys = [self.key(v) for v in values]
        need(all(a < b if strict else a <= b for a, b in zip(keys, keys[1:])), "canonical collection ordering")

    def source_path(self, value, budget, depth):
        need(type(value) is list and 0 < len(value) <= self.bounds["path_segments"], "source path shape/count")
        budget.node(depth, "array", len(value))
        result = []
        for segment in value:
            need(type(segment) is str and segment != "", "nonempty path segment")
            result.append(budget.string(segment, depth + 1))
        return result

    def source_members(self, value, budget, depth):
        need(type(value) is list, "source member list")
        budget.node(depth, "object", len(value))
        names = set()
        for pair in value:
            need(type(pair) is list and len(pair) == 2, "source member pair")
            budget.key(pair[0])
            need(pair[0] not in names, "duplicate source member")
            names.add(pair[0])
        return {key: self.source_value(item, budget, depth + 1) for key, item in value}

    def source_value(self, descriptor, budget, depth):
        need(type(descriptor) is dict and type(descriptor.get("kind")) is str, "descriptor shape/kind")
        kind = descriptor["kind"]
        if kind == "null":
            closed(descriptor, {"kind"})
            budget.node(depth, "scalar")
            return None
        if kind == "list":
            closed(descriptor, {"kind", "items"})
            values = descriptor["items"]
            need(type(values) is list, "list descriptor payload")
            budget.node(depth, "array", len(values))
            return [self.source_value(v, budget, depth + 1) for v in values]
        if kind == "object":
            closed(descriptor, {"kind", "members"})
            return self.source_members(descriptor["members"], budget, depth)
        closed(descriptor, {"kind", "value"})
        value = descriptor["value"]
        if kind in ("string", "enumeration"):
            need(kind != "enumeration" or value != "", "missing enumeration name")
            return budget.string(value, depth)
        budget.node(depth, "scalar")
        if kind == "boolean":
            need(type(value) is bool, "Boolean descriptor payload")
        elif kind == "integer":
            need(type(value) is int and abs(value) <= self.bounds["integer_magnitude"], "integer descriptor payload/magnitude")
        elif kind == "float":
            need(type(value) is float and math.isfinite(value) and abs(value) <= self.bounds["float_magnitude"], "native Float descriptor payload/magnitude")
        else:
            raise Invalid("unknown descriptor kind")
        return value

    def source_filter(self, value, budget, depth):
        need(type(value) is list and value and type(value[0]) is str, "source filter shape")
        op = value[0]
        arity = {"true": 1, "false": 1, "and": 2, "or": 2, "not": 2, "is_null": 2,
                 "eq": 3, "ne": 3, "lt": 3, "lte": 3, "gt": 3, "gte": 3, "in": 3}
        need(op in arity and len(value) == arity[op], "source filter operator/arity")
        budget.node(depth, "array", len(value))
        op = budget.string(op, depth + 1)
        if op in ("true", "false"):
            return [op]
        if op in ("and", "or"):
            children = value[1]
            need(type(children) is list and children, "nonempty filter children")
            budget.node(depth + 1, "array", len(children))
            return [op, self.order([self.source_filter(v, budget, depth + 2) for v in children], False)]
        if op == "not":
            return [op, self.source_filter(value[1], budget, depth + 1)]
        path = self.source_path(value[1], budget, depth + 1)
        if op == "is_null":
            return [op, path]
        if op == "in":
            values = value[2]
            need(type(values) is list and values, "nonempty in members")
            budget.node(depth + 1, "array", len(values))
            converted = [self.source_value(v, budget, depth + 2) for v in values]
            need(all(v is not None for v in converted), "in null spelling")
            return [op, path, self.order(converted, True)]
        operand = self.source_value(value[2], budget, depth + 1)
        need(op not in ("eq", "ne") or operand is not None, "eq/ne null spelling")
        return [op, path, operand]

    def project(self, query):
        closed(query, QUERY_FIELDS)
        need(query["resource"] != "" and query["field"] != "", "nonempty source identities")
        budget = Budget(self.bounds)
        budget.node(0, "object", 7)
        for name in QUERY_FIELDS:
            budget.key(name)
        result = {"resource": budget.string(query["resource"], 1),
                  "field": budget.string(query["field"], 1),
                  "arguments": self.source_members(query["arguments"], budget, 1),
                  "filter": self.source_filter(query["filter"], budget, 1)}
        selections = query["selections"]
        need(type(selections) is list, "selections list")
        budget.node(1, "array", len(selections))
        result["selections"] = self.order([self.source_path(v, budget, 2) for v in selections], True)
        sort = query["sort"]
        need(type(sort) is list, "sort list")
        budget.node(1, "array", len(sort))
        result["sort"], seen = [], set()
        for pair in sort:
            need(type(pair) is list and len(pair) == 2, "sort pair")
            budget.node(2, "array", 2)
            path = self.source_path(pair[0], budget, 3)
            key = self.key(path)
            need(key not in seen, "repeated sort path")
            seen.add(key)
            need(type(pair[1]) is str and pair[1] in ("asc", "desc"), "sort direction")
            result["sort"].append([path, budget.string(pair[1], 3)])
        page = query["page"]
        need(type(page) is dict and set(page) <= {"limit", "offset"}, "page members")
        budget.node(1, "object", len(page))
        result["page"] = {}
        for key, value in page.items():
            budget.key(key)
            need(type(value) is int and 0 <= value <= self.bounds["integer_magnitude"], "page integer")
            budget.node(2, "scalar")
            result["page"][key] = value
        self.output_ready(result)
        return result

    def output_path(self, path):
        need(type(path) is list and 0 < len(path) <= self.bounds["path_segments"], "output path")
        need(all(type(s) is str and s and len(text(s)) <= self.bounds["string_bytes"] for s in path), "output path segment")

    def output_filter(self, value):
        need(type(value) is list and value and type(value[0]) is str, "output filter")
        op, n = value[0], len(value)
        if op in ("true", "false"):
            need(n == 1, "constant filter arity")
        elif op in ("and", "or"):
            need(n == 2 and type(value[1]) is list and value[1], "Boolean filter children")
            for child in value[1]:
                self.output_filter(child)
            self.ordered(value[1], False)
        elif op == "not":
            need(n == 2, "not arity")
            self.output_filter(value[1])
        elif op == "is_null":
            need(n == 2, "is_null arity")
            self.output_path(value[1])
        elif op in ("eq", "ne", "lt", "lte", "gt", "gte"):
            need(n == 3, "comparison arity")
            self.output_path(value[1])
            need(op not in ("eq", "ne") or value[2] is not None, "eq/ne null")
        elif op == "in":
            need(n == 3 and type(value[2]) is list and value[2], "in arity/members")
            self.output_path(value[1])
            need(all(v is not None for v in value[2]), "output in null spelling")
            self.ordered(value[2], True)
        else:
            raise Invalid("output filter operator")

    def output_ready(self, value):
        # Pure project/output grammar and minimum P only; no artifact limits.
        # The existing independent owner checks raw and transformed P trees and
        # JCS bounds. A one-byte legal operation proves only the minimum P.
        try:
            self.ref.request_material(self.node, "q", value, self.bounds)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise Invalid("minimum request preflight") from None
        closed(value, QUERY_FIELDS)
        need(type(value["resource"]) is str and value["resource"] and type(value["field"]) is str and value["field"], "nonempty output identities")
        need(type(value["arguments"]) is dict, "output arguments")
        self.output_filter(value["filter"])
        need(type(value["selections"]) is list, "output selections")
        for path in value["selections"]:
            self.output_path(path)
        self.ordered(value["selections"], True)
        need(type(value["sort"]) is list, "output sort")
        seen = set()
        for pair in value["sort"]:
            need(type(pair) is list and len(pair) == 2 and type(pair[1]) is str and pair[1] in ("asc", "desc"), "output sort pair")
            self.output_path(pair[0])
            key = self.key(pair[0])
            need(key not in seen, "output repeated sort path")
            seen.add(key)
        page = value["page"]
        need(type(page) is dict and set(page) <= {"limit", "offset"}, "output page")
        need(all(type(v) is int and v >= 0 for v in page.values()), "output page integer")
        return self.key(value)

    def artifact(self, value):
        raw = self.output_ready(value)
        need(len(raw) <= self.bounds["json_bytes"] and 0 < len(raw) <= self.bounds["artifact_bytes"], "artifact length")
        # Required shared limits: canonical numeric lexemes can differ from
        # source numeric tags, notably integral floats and exponent expansion.
        RawJson(raw, self.bounds).parse()
        return raw

    def inverse(self, wire):
        need(type(wire) is list and wire and type(wire[0]) is str, "tag shape")
        tag = wire[0]
        if tag == "null":
            need(len(wire) == 1, "null tag arity")
            return None
        need(len(wire) == 2, "tag arity")
        value = wire[1]
        if tag == "boolean":
            need(type(value) is bool, "Boolean tag payload")
        elif tag == "integer":
            need(type(value) is int and abs(value) <= self.bounds["integer_magnitude"], "integer tag lexeme")
        elif tag == "float":
            need(type(value) in (int, float), "float tag payload")
            value = float(value)
            need(math.isfinite(value) and abs(value) <= self.bounds["float_magnitude"], "inverse float magnitude")
        elif tag == "string":
            need(type(value) is str, "string tag payload")
        elif tag == "array":
            need(type(value) is list, "array tag payload")
            value = [self.inverse(v) for v in value]
        elif tag == "object":
            need(type(value) is dict, "object tag payload")
            value = {key: self.inverse(v) for key, v in value.items()}
        else:
            raise Invalid("unknown tag")
        return value

    def decode(self, raw):
        need(type(raw) is bytes and len(raw) <= self.bounds["artifact_bytes"], "received artifact length")
        wire = RawJson(raw, self.bounds).parse()
        need(self.node.encode(wire) == raw, "exact canonical bytes")
        value = self.inverse(wire)
        need(self.artifact(value) == raw, "closed inverse output/re-encoding")
        return value

    def material(self, value, configured_operation):
        # The primary API verdict is not a promise about any later API.
        projection = self.output_ready(value)
        result = {"verdict": "valid", "projected_typed_json_hex_chunks": chunks(metadata_bytes(self.ref.typed(value))),
                  "projection_jcs_hex_chunks": chunks(projection)}
        try:
            raw = self.artifact(value)
        except Invalid as error:
            result["artifact"] = {"verdict": "invalid", "reason": str(error)}
            result["decode_artifact"] = {"verdict": "not_invoked", "reason": "no admitted artifact produced"}
        else:
            digest = hashlib.sha256(self.ref.ARTIFACT + raw).digest()
            result.update({"artifact": {"verdict": "valid"},
                           "artifact_hex_chunks": chunks(raw), "artifact_base64url_chunks": [b64(raw)[i:i+4096] for i in range(0,len(b64(raw)),4096)],
                           "artifact_digest_hex": digest.hex(), "artifact_digest_base64url": b64(digest)})
            try:
                decoded = self.decode(raw)
            except Invalid as error:
                raise AssertionError("reference artifact/inverse law: " + str(error)) from None
            if self.key(value) != self.key(decoded):
                raise AssertionError("reference typed artifact inverse law")
            result["decode_artifact"] = {"verdict": "valid"}
        # Separately evaluate the actual configured operation's existing P.
        try:
            request = self.ref.request_material(self.node, configured_operation, value, self.bounds)
            digest = hashlib.sha256(self.ref.REQUEST + request).digest()
            result["configured_request"] = {"verdict": "valid", "preimage_hex_chunks": chunks(request), "digest_hex": digest.hex(), "digest_base64url": b64(digest)}
        except (ValueError, TypeError, UnicodeError, RecursionError):
            result["configured_request"] = {"verdict": "invalid"}
        return result

# The artifact API takes the native algebra. This metadata codec is not its
# artifact decoder: a float payload must be a native float, not an integer.
def runtime_value(wire):
    if type(wire) is not list or not wire or type(wire[0]) is not str:
        raise ConstructionRefusal("runtime algebra metadata tag")
    kind = wire[0]
    if kind == "null" and len(wire) == 1:
        return None
    if len(wire) != 2:
        raise ConstructionRefusal("runtime algebra metadata arity")
    payload = wire[1]
    if kind in ("boolean", "integer", "float", "string"):
        expected = {"boolean": bool, "integer": int, "float": float, "string": str}[kind]
        if type(payload) is not expected:
            raise ConstructionRefusal("runtime algebra metadata payload")
        return payload
    if kind == "array" and type(payload) is list:
        return [runtime_value(v) for v in payload]
    if kind == "object" and type(payload) is list:
        out = {}
        for pair in payload:
            if type(pair) is not list or len(pair) != 2 or type(pair[0]) is not str or pair[0] in out:
                raise ConstructionRefusal("runtime object constructor/duplicate")
            out[pair[0]] = runtime_value(pair[1])
        return out
    raise ConstructionRefusal("runtime algebra metadata kind")

def runtime_metadata(value):
    if type(value) is dict:
        return ["object", [[k, runtime_metadata(v)] for k, v in value.items()]]
    if type(value) is list:
        return ["array", [runtime_metadata(v) for v in value]]
    if value is None:
        return ["null"]
    kind = {bool: "boolean", int: "integer", float: "float", str: "string"}.get(type(value))
    need(kind is not None, "runtime metadata type")
    return [kind, value]

def descriptor(kind, value=None):
    return {"kind": kind} if kind == "null" else {"kind": kind, "value": value}

def base_query():
    return {"resource": "resource", "field": "field", "arguments": [], "filter": ["true"],
            "selections": [], "sort": [], "page": {}}

def constructed_cases(model):
    cases, relations = [], []
    def add(name, source, verdict="valid", bounds=None, surface="project", operation="query", recipes=None, boundary="native_runtime", artifact_expect=None):
        row = {"id": name, "surface": surface, "input": copy.deepcopy(source), "bounds": bounds or {},
               "operation": operation, "expect": verdict, "obligation_class": boundary,
               "origin": {"kind": "constructed_table"}}
        if artifact_expect is not None:
            row["expect_artifact"] = artifact_expect
        if recipes:
            row["runtime_recipes"] = recipes
        cases.append(row)
        return name
    def query(name, **members):
        value = base_query()
        value.update(members)
        add(name, value)
        return value
    query("empty-collections")
    query("resource-only", resource="other-resource")
    query("field-only", field="other-field")
    query("integral-float", arguments=[["n", descriptor("float", 3.0)]])
    query("integer", arguments=[["n", descriptor("integer", 3)]])
    query("enum-name", arguments=[["name", descriptor("enumeration", "PUBLIC_NAME")]])
    query("enum-as-string", arguments=[["name", descriptor("string", "PUBLIC_NAME")]])
    query("explicit-null", arguments=[["n", descriptor("null")]])
    query("default-present", arguments=[["default", descriptor("boolean", False)]])
    query("negative-zero", arguments=[["n", descriptor("float", -0.0)]])
    query("positive-zero", arguments=[["n", descriptor("float", 0.0)]])
    query("nested-containers", arguments=[["input", {"kind": "object", "members": [["list", {"kind": "list", "items": [descriptor("integer", 3), descriptor("float", 3.0), descriptor("null")]}]]}]])
    query("opaque-identities", resource=" \0 😀 / identity ", field="opaque field")
    query("noncharacter-is-valid-unicode", arguments=[["\uffff", descriptor("string", "\uffff")]])
    query("utf8-selections", selections=[["😀"], ["\ue000"], ["a"], ["😀"]])
    query("utf8-selections-permuted", selections=[["a"], ["\ue000"], ["😀"]])
    children = [["eq", ["😀"], descriptor("integer", 1)], ["eq", ["\ue000"], descriptor("integer", 2)], ["true"]]
    for op in ("and", "or"):
        query(op + "-children", filter=[op, children + [children[0]]])
        query(op + "-permuted", filter=[op, list(reversed(children + [children[0]]))])
        query(op + "-without-duplicate", filter=[op, children])
        relations.extend([{"kind": "equal", "left": op + "-children", "right": op + "-permuted"},
                          {"kind": "unequal", "left": op + "-children", "right": op + "-without-duplicate"}])
    values = [descriptor("integer", 3), descriptor("float", 3.0), descriptor("string", "\ue000"), descriptor("string", "😀")]
    query("in-typed-set", filter=["in", ["n"], values + values])
    query("in-typed-set-permuted", filter=["in", ["n"], list(reversed(values))])
    for op in ("eq", "ne", "lt", "lte", "gt", "gte"):
        query("filter-" + op, filter=[op, ["n"], descriptor("integer", 1)])
    query("filter-eq-changed-path", filter=["eq", ["other"], descriptor("integer", 1)])
    query("filter-eq-changed-literal", filter=["eq", ["n"], descriptor("integer", 2)])
    query("filter-false", filter=["false"])
    query("filter-not", filter=["not", ["true"]])
    query("filter-null", filter=["is_null", ["n"]])
    query("filter-grouped", filter=["and", [["and", [["true"]]], ["false"]]])
    query("filter-ungrouped", filter=["and", [["true"], ["false"]]])
    query("sort-first", sort=[[["a"], "asc"], [["b"], "desc"]])
    query("sort-swapped", sort=[[["b"], "desc"], [["a"], "asc"]])
    query("page-zero", page={"limit": 0, "offset": 0})
    query("page-limit", page={"limit": 1, "offset": 0})
    query("page-offset", page={"limit": 0, "offset": 1})
    for sign in (1, -1):
        suffix = "positive" if sign > 0 else "negative"
        for kind in ("integer", "float"):
            n = sign * 9007199254740991
            value = float(n) if kind == "float" else n
            query(kind + "-maximum-" + suffix, arguments=[["n", descriptor(kind, value)]])
            n = sign * 9007199254740992
            value = float(n) if kind == "float" else n
            q = base_query();q["arguments"] = [["n", descriptor(kind, value)]]
            # These exact +/-2**53 values fit i64 and finite binary64.
            add(kind + "-over-" + suffix, q, "invalid", boundary="native_runtime")
    for spelling in ("nan", "inf", "-inf"):
        q = base_query();q["arguments"] = [["n", descriptor("float", 0.0)]]
        # Rust/Go/Python can supply these Float payloads; the actual Elixir
        # Float constructor refuses them. Each SDK must prove its own phase.
        add("nonfinite-" + spelling.replace("-", "negative-"), q, "invalid", boundary="runtime_or_static", recipes=[{"path": ["arguments", 0, 1, "value"], "kind": "float_lexeme", "value": spelling}])
    for name, argument in (("float-from-integer-refused", descriptor("float", 3)),
                           ("integer-from-boolean-refused", descriptor("integer", True)),
                           ("empty-enum", descriptor("enumeration", "")),
                           ("unknown-descriptor", {"kind": "custom", "value": "opaque"}),
                           ("missing-enum-name", {"kind": "enumeration"})):
        q = base_query();q["arguments"] = [["n", argument]]
        add(name, q, "invalid", boundary="native_runtime" if name == "empty-enum" else "runtime_or_static")
    negatives = {
        "empty-path": {"selections": [[]]}, "empty-segment": {"selections": [[""]]},
        "duplicate-argument": {"arguments": [["a", descriptor("null")], ["a", descriptor("integer", 1)]]},
        "repeated-sort-path": {"sort": [[["a"], "asc"], [["a"], "desc"]]},
        "unknown-direction": {"sort": [[["a"], "ASC"]]},
        "empty-and": {"filter": ["and", []]}, "empty-or": {"filter": ["or", []]},
        "empty-in": {"filter": ["in", ["n"], []]}, "unknown-operator": {"filter": ["unknown"]},
        "bad-arity": {"filter": ["true", None]},
        "eq-null": {"filter": ["eq", ["n"], descriptor("null")]},
        "ne-null": {"filter": ["ne", ["n"], descriptor("null")]},
        "page-float": {"page": {"limit": 1.0}}, "page-boolean": {"page": {"limit": True}},
        "page-negative": {"page": {"offset": -1}}, "page-unknown": {"page": {"cursor": "x"}},
    }
    # These are malformed values inside the actual closed DTO, not absent
    # variants or wrong payload types. They must reach the native API.
    native_negatives = {"empty-path", "empty-segment", "duplicate-argument", "repeated-sort-path",
                        "empty-and", "empty-or", "empty-in", "eq-null", "ne-null", "page-negative"}
    need(native_negatives <= set(negatives), "native obligation roster")
    for name, changes in negatives.items():
        q = base_query();q.update(changes)
        add(name, q, "invalid", boundary="native_runtime" if name in native_negatives else "runtime_or_static")
    for field in sorted(QUERY_FIELDS):
        q = base_query();del q[field]
        add("missing-" + field, q, "invalid", boundary="runtime_or_static")
    q = base_query();q["unknown"] = None
    add("unknown-query-member", q, "invalid", boundary="runtime_or_static")
    for name, bounds in (("zero-depth-bound", {"depth": 0}), ("widened-string-bound", {"string_bytes": 8193}), ("unknown-bound", {"unknown": 1})):
        # Actual public Bounds-constructor calls; no Project API call follows
        # a refused constructor. Keep this verdict/count separate.
        add(name, base_query(), "construction_refusal", bounds=bounds, boundary="native_runtime")
    q = base_query();q["selections"] = [["x" * 40]]
    add("path-value-not-key-bound", q, bounds={"key_bytes": 16})
    add("path-string-bound", q, "invalid", bounds={"string_bytes": 32})
    q = base_query();q["arguments"] = [["x" * 17, descriptor("null")]]
    add("member-key-bound", q, "invalid", bounds={"key_bytes": 16})
    q = base_query();q["arguments"] = [["n", descriptor("float", 3.0)]]
    add("canonical-float-readback-integer-bound", q, bounds={"integer_magnitude": 1}, artifact_expect="invalid")
    add("pure-project-artifact-byte-bound", base_query(), bounds={"artifact_bytes": 1}, artifact_expect="invalid")
    add("pure-project-json-byte-bound", base_query(), bounds={"json_bytes": 1}, artifact_expect="invalid")
    q = base_query();q["arguments"] = [["n", descriptor("float", 1e15)]]
    add("canonical-lexeme-default", q)
    add("pure-project-canonical-lexeme-bound", q, bounds={"number_lexeme_bytes": 6}, artifact_expect="invalid")
    for name, changes, bounds in (
        ("source-array-bound", {"arguments": [["n", {"kind": "list", "items": [descriptor("integer", 1)] * 17}]]}, {"array_items": 16}),
        ("source-object-bound", {"arguments": [[str(i), descriptor("null")] for i in range(17)]}, {"object_members": 16}),
        ("source-node-bound", {"arguments": [["n", {"kind": "list", "items": [descriptor("integer", 1)] * 40}]]}, {"total_nodes": 32}),
        ("transformed-depth-bound", {}, {"depth": 4}),
        ("path-segment-bound", {"selections": [["x"] * 33]}, {}),
        ("transformed-jcs-byte-bound", {}, {"jcs_bytes": 16}),
    ):
        q = base_query();q.update(changes)
        add(name, q, "invalid", bounds=bounds)
    native = model.project(base_query())
    golden = b'["object",{"arguments":["object",{}],"field":["string","field"],"filter":["array",[["string","true"]]],"page":["object",{}],"resource":["string","resource"],"selections":["array",[]],"sort":["array",[]]}]'
    need(model.artifact(native) == golden, "independently written table golden control")
    add("canonical-decode", {"raw_hex": golden.hex()}, surface="decode", boundary="raw_bytes")
    for name, bounds in (("artifact", {"artifact_bytes": 1}), ("json", {"json_bytes": 1})):
        add("strict-" + name + "-artifact-bound", {"runtime_algebra": runtime_metadata(native)}, "invalid", bounds=bounds, surface="artifact")
        add("strict-" + name + "-decode-bound", {"raw_hex": golden.hex()}, "invalid", bounds=bounds, surface="decode", boundary="raw_bytes")

    add("minimum-P-does-not-prove-configured-operation", base_query(), bounds={"jcs_bytes": len(golden) + 6}, operation="q" * 128)

    for name, raw in (("leading-space", b" " + golden), ("trailing-token", golden + b"false"),
                      ("malformed-utf8", b"\xff"), ("duplicate-raw-member", b'["object",{"a":["null"],"a":["null"]}]'),
                      ("raw-nonfinite", b'["float",NaN]'), ("raw-over-positive", b'["integer",9007199254740992]'),
                      ("raw-over-negative", b'["integer",-9007199254740992]')):
        add(name, {"raw_hex": raw.hex()}, "invalid", surface="decode", boundary="raw_bytes")
    float_q = base_query();float_q["arguments"] = [["n", descriptor("float", 3.0)]]
    raw_float = model.artifact(model.project(float_q))
    add("float-integer-lexeme-accepted", {"raw_hex": raw_float.hex()}, surface="decode", boundary="raw_bytes")
    for name, spelling in (("integer-float-lexeme", b'["integer",3.0]'), ("unknown-tag", b'["unknown",3]'),
                           ("extra-tag-element", b'["float",3,null]'), ("wrong-tag-payload", b'["boolean",3]'),
                           ("integer-canonical-fraction-lexeme", b'["integer",3.5]')):
        raw = raw_float.replace(b'["float",3]', spelling, 1)
        need(raw != raw_float, "raw mutation has one material target")
        add(name, {"raw_hex": raw.hex()}, "invalid", surface="decode", boundary="raw_bytes")
    for name, changes in (("output-page-float", {"page": {"limit": 1.0}}), ("output-extra", {"unknown": None}),
                          ("output-unsorted-selections", {"selections": [["z"], ["a"]]}),
                          ("output-duplicate-selections", {"selections": [["a"], ["a"]]}),
                          ("output-duplicate-in", {"filter": ["in", ["n"], [3, 3]]})):
        value = copy.deepcopy(native);value.update(changes)
        add(name, {"runtime_algebra": runtime_metadata(value)}, "invalid", surface="artifact")
    # Compute the reference boundary only when the authorized builder runs.
    # This is not an assumed SDK nesting maximum or a query-engine observation.
    f, last, first_bad = ["true"], None, None
    for n in range(model.bounds["depth"] + 2):
        q = base_query();q["filter"] = copy.deepcopy(f)
        try:
            model.project(q)
        except Invalid:
            if first_bad is None:
                first_bad = q
        else:
            need(first_bad is None, "nesting admission remains monotonic")
            last = q
        f = ["and", [f]]
    need(last is not None and first_bad is not None, "measured model nesting boundary")
    add("reference-last-nesting", last)
    add("reference-first-nesting-refusal", first_bad, "invalid")
    relations.extend([
        {"kind": "unequal", "left": "integral-float", "right": "integer"},
        *[{"kind": "unequal", "left": "empty-collections", "right": name} for name in ("resource-only", "field-only", "integer", "filter-false", "utf8-selections", "sort-first", "page-zero")],
        {"kind": "unequal", "left": "filter-eq", "right": "filter-eq-changed-path"},
        {"kind": "unequal", "left": "filter-eq", "right": "filter-eq-changed-literal"},
        {"kind": "equal", "left": "enum-name", "right": "enum-as-string"},
        {"kind": "projection_equal", "left": "integral-float", "right": "canonical-float-readback-integer-bound"},
        {"kind": "projection_equal", "left": "empty-collections", "right": "pure-project-artifact-byte-bound"},
        {"kind": "projection_equal", "left": "empty-collections", "right": "pure-project-json-byte-bound"},
        {"kind": "projection_equal", "left": "canonical-lexeme-default", "right": "pure-project-canonical-lexeme-bound"},
        {"kind": "unequal", "left": "empty-collections", "right": "explicit-null"},
        {"kind": "unequal", "left": "empty-collections", "right": "default-present"},
        {"kind": "equal", "left": "negative-zero", "right": "positive-zero"},
        {"kind": "equal", "left": "utf8-selections", "right": "utf8-selections-permuted"},
        {"kind": "equal", "left": "in-typed-set", "right": "in-typed-set-permuted"},
        {"kind": "unequal", "left": "filter-grouped", "right": "filter-ungrouped"},
        {"kind": "unequal", "left": "sort-first", "right": "sort-swapped"},
        {"kind": "unequal", "left": "page-zero", "right": "page-limit"},
        {"kind": "unequal", "left": "page-zero", "right": "page-offset"},
    ])
    return cases, relations

def restore(case):
    value, paths = copy.deepcopy(case["input"]), []
    recipes = case.get("runtime_recipes", [])
    need(type(recipes) is list and len(recipes) <= 32, "recipe count")
    for recipe in recipes:
        closed(recipe, {"path", "kind", "value"})
        path = recipe["path"]
        need(type(path) is list and 0 < len(path) <= 64, "recipe path")
        need(all(type(p) in (str, int) and (type(p) is not int or p >= 0) for p in path), "recipe path part")
        need(all(not(path[:len(p)] == p or p[:len(path)] == path) for p in paths), "overlapping recipes")
        paths.append(path)
        owner = value
        for part in path[:-1]:
            need((type(owner) is dict and type(part) is str and part in owner) or
                 (type(owner) is list and type(part) is int and part < len(owner)), "recipe traversal")
            owner = owner[part]
        last = path[-1]
        need((type(owner) is dict and type(last) is str and last in owner) or
             (type(owner) is list and type(last) is int and last < len(owner)), "recipe target")
        kind, payload = recipe["kind"], recipe["value"]
        if kind == "float_lexeme":
            need(type(payload) is str and payload in ("nan", "inf", "-inf"), "nonfinite recipe")
            replacement = float(payload)
        elif kind == "integer_decimal":
            need(type(payload) is str and len(payload) <= 256 and re.fullmatch(r"-?(?:0|[1-9][0-9]*)", payload), "integer recipe")
            replacement = int(payload)
        elif kind == "string_code_points":
            need(type(payload) is list and len(payload) <= 16384 and all(type(v) is int and 0 <= v <= 0x10ffff for v in payload), "string recipe")
            replacement = "".join(chr(v) for v in payload)
        else:
            raise Invalid("unknown runtime recipe")
        owner[last] = replacement
    return value

def capture_origin(case, captures):
    origin = case["origin"]
    if origin == {"kind": "constructed_table"}:
        return origin
    closed(origin, {"kind", "capture_id"})
    need(origin["kind"] == "engine_capture" and captures is not None, "actual capture receipt required")
    need(not case.get("runtime_recipes"), "captured descriptors cannot be altered by recipes")
    matches = [r for r in captures["captures"] if r["id"] == origin["capture_id"]]
    need(len(matches) == 1, "unique saved engine capture")
    need(matches[0]["normalized_query_sha256"] == sha(metadata_bytes(case["input"])), "captured descriptor bytes")
    return origin  # A saved receipt link, not an independent rerun of the engine.

def evaluate(case, ref, node, captures):
    required = {"id", "surface", "input", "bounds", "operation", "expect", "obligation_class", "origin"}
    need(type(case) is dict and required <= set(case) <= required | {"runtime_recipes", "expect_artifact"}, "case members")
    need(type(case["id"]) is str and 0 < len(text(case["id"])) <= 128, "metadata case id")
    need(case["surface"] in ("project", "artifact", "decode") and case["expect"] in ("valid", "invalid", "construction_refusal"), "case surface/verdict")
    need(case["obligation_class"] in ("native_runtime", "runtime_or_static", "raw_bytes"), "obligation class")
    origin = capture_origin(case, captures)
    source = restore(case)
    try:
        try:
            model = Model(ref, node, case["bounds"])
        except (ValueError, TypeError) as error:
            raise ConstructionRefusal("bounds constructor: " + str(error)) from None
        if case["surface"] == "project":
            value = model.project(source)
        elif case["surface"] == "artifact":
            closed(source, {"runtime_algebra"})
            value = runtime_value(source["runtime_algebra"])
            model.artifact(value)
        else:
            closed(source, {"raw_hex"})
            need(type(source["raw_hex"]) is str and len(source["raw_hex"]) <= 2 * model.bounds["json_bytes"], "raw hex metadata bound")
            try:
                raw = bytes.fromhex(source["raw_hex"])
            except ValueError:
                raise ConstructionRefusal("raw hex metadata") from None
            value = model.decode(raw)
        expected = model.material(value, case["operation"])
    except ConstructionRefusal as error:
        expected = {"verdict": "construction_refusal", "reason": str(error), "api_executed": False}
    except (Invalid, ValueError, TypeError, UnicodeError, RecursionError) as error:
        expected = {"verdict": "invalid", "reason": str(error), "phase": case["surface"]}
    need(expected["verdict"] == case["expect"], "declared table obligation disagrees: " + case["id"])
    if "expect_artifact" in case:
        need(case["surface"] == "project" and expected["verdict"] == "valid", "artifact stage control has valid project")
        need(expected["artifact"]["verdict"] == case["expect_artifact"], "declared artifact-stage obligation: " + case["id"])

    return {"id": case["id"], "surface": case["surface"], "bounds": case["bounds"],
            "configured_operation": case["operation"], "origin": origin,
            "obligation_class": case["obligation_class"],
            "input_json_hex_chunks": chunks(metadata_bytes(case["input"])),
            "runtime_recipes": case.get("runtime_recipes", []), "expected": expected}

def write_json(out, name, value):
    raw = metadata_bytes(value)
    need(len(raw) <= SAVED_FILE_BYTES, "saved metadata file size")
    # Every saved metadata file must be readable with the ordinary existing
    # default tree bounds; large/deep runtime data is carried in hex chunks.
    with (out / name).open("xb") as stream:
        stream.write(raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}

def partition(out, rows, ref):
    files, pending = [], []
    for row in rows:
        trial = pending + [row]
        try:
            ref.validate_tree({"cases": trial}, ref.limits({}))
            fits = len(metadata_bytes({"cases": trial})) <= SAVED_FILE_BYTES
        except (ValueError, TypeError, UnicodeError):
            fits = False
        if pending and not fits:
            suffix = chr(ord("a") + len(files))
            need(len(files) < 26, "bounded case file roster")
            files.append(write_json(out, "projection-cases-" + suffix + ".json", {"cases": pending}))
            pending = [row]
        else:
            pending = trial
        ref.validate_tree({"cases": pending}, ref.limits({}))
        need(len(metadata_bytes({"cases": pending})) <= SAVED_FILE_BYTES, "one saved case too large")
    if pending:
        suffix = chr(ord("a") + len(files))
        need(len(files) < 26, "bounded case file roster")
        files.append(write_json(out, "projection-cases-" + suffix + ".json", {"cases": pending}))
    return files

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", type=Path, required=True, help="Explicit independent detached_artifact_digest_reference.py path")
    parser.add_argument("--reference-sha256", required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--engine-captures", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(args.reference.is_absolute() and args.reference.name == "detached_artifact_digest_reference.py", "explicit independent helper path")
    need(sha(args.reference.read_bytes()) == args.reference_sha256, "independent helper pin")
    need(not args.output.exists() and not args.output.is_symlink() and args.output.parent.is_dir(), "absent output directory required")
    source = metadata(args.input)
    closed(source, {"cases", "relations"})
    need(type(source["cases"]) is list and type(source["relations"]) is list, "input roster")
    captures = metadata(args.engine_captures) if args.engine_captures else None
    if captures is not None:
        need(type(captures) is dict and type(captures.get("exit_code")) is int and captures["exit_code"] == 0 and type(captures.get("command")) is list and type(captures.get("captures")) is list, "actual capture receipt shape")
    spec = importlib.util.spec_from_file_location("independent_bap_digest_reference", args.reference)
    need(spec is not None and spec.loader is not None, "independent helper loader")
    ref = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(ref)
    node = None
    args.output.mkdir()  # Own only this newly created directory; never overwrite.
    try:
        node = ref.NodeJcs()
        need(node.encode({"2": 1, "10": 2}) == b'{"10":2,"2":1}', "JCS numeric-member known positive")
        need(node.encode(["float", -0.0]) == b'["float",0]', "JCS binary64 signed-zero known positive")
        pure, relations = constructed_cases(Model(ref, node, {}))
        cases = pure + source["cases"]
        ids = [r["id"] for r in cases]
        need(len(set(ids)) == len(ids), "unique case IDs")
        rows = [evaluate(case, ref, node, captures) for case in cases]
        by_id = {r["id"]: r for r in rows}
        relations += source["relations"]
        for relation in relations:
            closed(relation, {"kind", "left", "right"})
            need(relation["kind"] in ("equal", "unequal", "projection_equal") and relation["left"] in by_id and relation["right"] in by_id, "relation references")
            left, right = (by_id[relation[k]]["expected"] for k in ("left", "right"))
            need(left["verdict"] == right["verdict"] == "valid", "relation valid controls")
            if relation["kind"] == "projection_equal":
                need(left["projection_jcs_hex_chunks"] == right["projection_jcs_hex_chunks"], "valid projected values agree independently of artifact admission")
            else:
                need(left["artifact"]["verdict"] == right["artifact"]["verdict"] == "valid", "artifact relation needs admitted artifacts")
                same = left["artifact_hex_chunks"] == right["artifact_hex_chunks"]
                need(same == (relation["kind"] == "equal"), "relation assertion")
        files = partition(args.output, rows, ref)
        ref.validate_tree(relations, ref.limits({}))
        relation_file = write_json(args.output, "relations.json", relations)
        files.append(relation_file)
        counts = {verdict: sum(r["expected"]["verdict"] == verdict for r in rows) for verdict in ("valid", "invalid", "construction_refusal")}
        index = {"artifact_format": FORMAT, "reference_source_sha256": sha(Path(__file__).read_bytes()),
                 "independent_digest_reference_sha256": args.reference_sha256,
                 "input_schema_sha256": sha(args.schema.read_bytes()), "files": files,
                 "case_count": len(rows), "counts": counts, "relation_count": len(relations),
                 "engine_capture_receipt_sha256": sha(args.engine_captures.read_bytes()) if args.engine_captures else None,
                 "engine_origin_count": sum(r["origin"]["kind"] == "engine_capture" for r in rows)}
        ref.validate_tree(index, ref.limits({}))
        write_json(args.output, "index.json", index)
        node.close()
        node = None
    except BaseException:
        try:
            if node is not None and node.process.poll() is None:
                # This is the exact child owned by NodeJcs, never a pattern kill.
                node.process.terminate()
                try:
                    node.process.wait(timeout=5)
                except Exception:
                    node.process.kill()
                    node.process.wait(timeout=5)
        finally:
            shutil.rmtree(args.output)  # Only the creation-scoped failed output.
        raise
    print(json.dumps({"output": str(args.output), "case_count": len(rows), "counts": counts,
                      "index_sha256": sha((args.output / "index.json").read_bytes())}, sort_keys=True))

if __name__ == "__main__":
    main()
