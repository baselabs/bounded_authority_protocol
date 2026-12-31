#!/usr/bin/env python3
"""Independent raw-frame/JCS tool-call reference. Imports no SDK or Elixir verifier.

The primary JSON Schema supplies structural assertions;
Node's number formatting/UTF-16 sorting supplies JCS independently of native SDKs.
"""
from __future__ import annotations
import decimal
import hashlib
import importlib.util
import json
import math
import re

FORMAT = "io.bounded-authority/mcp-tool-call"
REVISION = "2026-07-28"
CARRIER = "io.bounded-authority/capability-authorization"
PROTOCOL = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
FIXED = {CARRIER, PROTOCOL, CAPABILITIES, "io.modelcontextprotocol/clientInfo", "progressToken", "io.modelcontextprotocol/logLevel"}
OVERRIDES = {"name", "arguments", "projection", "format", "artifact_format", "authority", "skip-check"}
PARAMS = {"_meta", "name", "arguments", "inputResponses", "requestState"}
DOMAIN = b"BAP-ARTIFACT-PROOF\x00ARTIFACT\x00"
SCHEMA_SHA = "ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203"


def need(condition, label):
    if not condition:
        raise ValueError(label)


def metadata_key(value, prefix_required=False):
    if type(value) is not str:
        return False
    parts = value.split("/")
    if len(parts) not in (1, 2) or (prefix_required and len(parts) != 2):
        return False
    name = parts[-1]
    if name and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?", name) is None:
        return False
    if len(parts) == 2:
        return re.fullmatch(r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*", parts[0]) is not None
    return True


def transit_key(key):
    if not metadata_key(key) or key in FIXED | OVERRIDES:
        return False
    if "/" in key:
        prefix = key.split("/", 1)[0]
        if prefix.lower() == "io.bounded-authority":
            return False
        labels = prefix.split(".")
        if len(labels) > 1 and labels[1].lower() in ("mcp", "modelcontextprotocol"):
            return False
    return True


def schema_valid(value, schema, definitions):
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[1]
        if name in ("MetaObject", "RequestMetaObject") and (type(value) is not dict or not all(metadata_key(k) for k in value)):
            return False
        if name == "Root" and (type(value) is not dict or type(value.get("uri")) is not str or not value["uri"].startswith("file://")):
            return False
        return schema_valid(value, definitions[name], definitions)
    if "anyOf" in schema and not any(schema_valid(value, part, definitions) for part in schema["anyOf"]):
        return False
    if "const" in schema and (type(value) is not type(schema["const"]) or value != schema["const"]):
        return False
    if "enum" in schema and not any(type(value) is type(item) and value == item for item in schema["enum"]):
        return False
    def kind_matches(kind):
        if kind == "integer":
            return type(value) is int or (type(value) is float and math.isfinite(value) and value.is_integer())
        if kind == "number":
            return type(value) in (int, float)
        return type(value) is {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}[kind]
    if "type" in schema:
        kinds = schema["type"] if type(schema["type"]) is list else [schema["type"]]
        if not any(kind_matches(kind) for kind in kinds):
            return False
    if type(value) is dict:
        if not all(key in value for key in schema.get("required", [])):
            return False
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", {})
        for key, item in value.items():
            if not schema_valid(item, properties.get(key, extra), definitions):
                return False
        # This is the explicit extension-identifier MUST from the pinned primary,
        # separate from transit-only reserved namespace refusal.
        if schema is definitions["ClientCapabilities"] and "extensions" in value:
            if not all(metadata_key(key, True) for key in value["extensions"]):
                return False
    if type(value) is list and "items" in schema:
        if not all(schema_valid(item, schema["items"], definitions) for item in value):
            return False
    if type(value) in (int, float):
        if "minimum" in schema and value < schema["minimum"]:
            return False
        if "maximum" in schema and value > schema["maximum"]:
            return False
    return True


def whole_i_json(value):
    if type(value) is str:
        need(not any(0xD800 <= ord(c) <= 0xDFFF or 0xFDD0 <= ord(c) <= 0xFDEF or ord(c) % 65536 in (0xFFFE, 0xFFFF) for c in value), "I-JSON character")
    elif type(value) is dict:
        for key, item in value.items():
            whole_i_json(key)
            whole_i_json(item)
    elif type(value) is list:
        for item in value:
            whole_i_json(item)


def decode(raw, bounds, reference):
    need(type(raw) is bytes and len(raw) <= bounds["json_bytes"], "frame byte bound")
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate decoded member")
            result[key] = value
        return result
    def number(token, floating):
        need(len(token.encode()) <= bounds["number_lexeme_bytes"], "raw numeric lexeme")
        need(abs(decimal.Decimal(token)) <= bounds["float_magnitude" if floating else "integer_magnitude"], "exact numeric magnitude")
        return float(token) if floating else int(token)
    def nonfinite(_token):
        raise ValueError("nonfinite spelling")
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_int=lambda token: number(token, False), parse_float=lambda token: number(token, True), parse_constant=nonfinite)
    reference.validate_tree(result, bounds)
    whole_i_json(result)
    return result


def prepare(raw, context, overrides, definitions, node, reference):
    bounds = reference.limits(overrides)
    need(type(context) is dict and set(context) == {"artifact_format", "operation", "required_capabilities", "transit_metadata_keys"}, "closed context")
    need(context["artifact_format"] == FORMAT, "format mapping")
    reference.operation(context["artifact_format"], bounds)
    reference.operation(context["operation"], bounds)
    paths = context["required_capabilities"]
    transit = context["transit_metadata_keys"]
    need(type(paths) is list and len(paths) <= bounds["array_items"], "capability collection")
    for path in paths:
        need(type(path) is list and 0 < len(path) <= bounds["path_segments"], "capability path")
        for key in path:
            need(type(key) is str and len(key.encode()) <= bounds["key_bytes"], "capability key")
            whole_i_json(key)
    need(type(transit) is list and len(transit) <= min(16, bounds["array_items"]), "transit collection")
    need(all(transit_key(key) and len(key.encode()) <= bounds["key_bytes"] for key in transit), "transit key")
    frame = decode(raw, bounds, reference)
    need(type(frame) is dict and set(frame) == {"jsonrpc", "id", "method", "params"}, "closed frame")
    need(frame["jsonrpc"] == "2.0" and frame["method"] == "tools/call" and type(frame["id"]) in (str, int), "RPC literals and ID")
    params = frame["params"]
    need(type(params) is dict and set(params) <= PARAMS, "closed parameters")
    need(schema_valid(params, {"$ref": "#/$defs/CallToolRequestParams"}, definitions), "pinned schema")
    need(params["name"] == context["operation"], "host operation")
    metadata = params["_meta"]
    need(set(metadata) <= FIXED | set(transit) and metadata[PROTOCOL] == REVISION, "closed metadata and revision")
    carrier = metadata.get(CARRIER)
    need(type(carrier) is dict and set(carrier) == {"grant", "proof"}, "closed carrier")
    need(all(type(value) is str and 0 < len(value.encode()) <= min(bounds["string_bytes"], bounds["compact_bytes"]) for value in carrier.values()), "carried compact")
    for compact in carrier.values():
        segments = compact.split(".")
        need(len(segments) == 3 and all(0 < len(part.encode()) <= bounds["encoded_segment_bytes"] for part in segments), "bounded compact shape")
    for path in paths:
        value = metadata[CAPABILITIES]
        for key in path:
            need(type(value) is dict and key in value, "required capability")
            value = value[key]
    stripped = {key: value for key, value in params.items() if key != "_meta"}
    artifact = node.encode(stripped)
    need(0 < len(artifact) <= min(bounds["jcs_bytes"], bounds["artifact_bytes"]), "canonical artifact byte bound")
    dispatch = decode(artifact, bounds, reference)
    arguments = dispatch.get("arguments", {})
    request = reference.request_material(node, context["operation"], arguments, bounds)
    return {"artifact_base64url": reference.b64(artifact), "artifact_digest_base64url": reference.b64(hashlib.sha256(DOMAIN + artifact).digest()), "cast_arguments_typed": reference.typed(arguments), "dispatch_parameters_typed": reference.typed(dispatch), "grant": carrier["grant"], "proof": carrier["proof"], "request_digest_base64url": reference.b64(hashlib.sha256(b"BAP2-REQUEST\x00" + request).digest())}


def load_reference(path):
    spec = importlib.util.spec_from_file_location("tool_call_standalone_arrival_reference", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
