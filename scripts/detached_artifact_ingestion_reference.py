#!/usr/bin/env python3
"""Independently verify and re-encode saved ingestion vectors.

The tracked public-arrival reference checks signatures and context. This module
owns ingestion input predicates, framing, and expected-byte comparisons.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import importlib.util
import ipaddress
import json
import math
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
MAX_INT = 9_007_199_254_740_991
DOMAIN = b"BAP-ARTIFACT-PROOF\0INGESTION\0"
ARTIFACT_DOMAIN = b"BAP-ARTIFACT-PROOF\0ARTIFACT\0"
ORDER = ("version", "issuer", "grant_id", "matched_audience", "issuer_key_fingerprint",
         "holder_thumbprint", "issued_at", "not_before", "expires_at", "proof_id",
         "invocation_id", "operation", "proof_issued_at", "grant_hash", "request_hash",
         "artifact_digest", "artifact_format")
INTEGERS = {"version", "issued_at", "not_before", "expires_at", "proof_issued_at"}
DIGESTS = {"issuer_key_fingerprint", "holder_thumbprint", "grant_hash", "request_hash", "artifact_digest"}
FACTS = set(ORDER) | {"authorization"}
MAXIMA = dict(compact_bytes=65536, encoded_segment_bytes=32768, decoded_segment_bytes=24576,
              json_bytes=65536, depth=32, object_members=64, array_items=256, total_nodes=4096,
              string_bytes=8192, key_bytes=128, number_lexeme_bytes=64,
              integer_magnitude=MAX_INT, float_magnitude=MAX_INT, kid_bytes=128, jcs_bytes=65536,
              uri_bytes=8192, identifier_bytes=512, nonce_bytes=512, method_bytes=32,
              operation_bytes=128, audiences=64, operations=64, selectors=64, path_segments=32,
              one_of_values=256, clock_skew=60, proof_max_age=300, chain_row_bytes=4096,
              chain_rows=65536, anchor_bytes=8192, archive_header_bytes=8192, key_transitions=256,
              archive_chunks=65796, archive_bytes=270820384, object_version_bytes=512,
              content_bytes=65536, response_body_bytes=16777216, artifact_bytes=1073741824,
              retention_location_bytes=8192, digest_bytes=32, public_key_bytes=32, signature_bytes=64)
INGESTION_META = {"case_files", "encoder_control_files", "relations_file", "case_count",
                  "valid_count", "invalid_count", "verified_context_count", "encoder_control_count",
                  "relation_count", "integer_encoding", "length_encoding", "maximum_preimage_bytes",
                  "saved_reference_sha256"}
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


class InvalidInput(ValueError):
    """Only deliberate ingestion predicate refusals use this class."""


def need(condition, label):
    if not condition:
        raise ValueError(label)


def valid(condition, label):
    if not condition:
        raise InvalidInput(label)


def exact(value, names, label):
    need(type(value) is dict and set(value) == set(names), label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def un64(value):
    valid(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]*", value) is not None, "base64url type/alphabet")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error):
        raise InvalidInput("base64url encoding") from None
    valid(b64(raw) == value, "canonical base64url")
    return raw


def text(value):
    valid(type(value) is str, "UTF-8 string type")
    try:
        return value.encode("utf-8")
    except UnicodeError:
        raise InvalidInput("invalid UTF-8 string") from None


def typed_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is float:
        return struct.pack(">d", left) == struct.pack(">d", right)
    if type(left) is dict:
        return left.keys() == right.keys() and all(typed_equal(v, right[k]) for k, v in left.items())
    if type(left) is list:
        return len(left) == len(right) and all(typed_equal(a, b) for a, b in zip(left, right))
    return left == right


def metadata(raw):
    need(type(raw) is bytes and len(raw) <= 65536, "metadata byte ceiling")
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate decoded JSON name")
            out[key] = value
        return out
    def number(token, floating=False):
        need(len(token) <= 64, "metadata number lexeme")
        value = float(token) if floating else int(token)
        need(math.isfinite(value) and abs(value) <= MAX_INT, "metadata numeric magnitude")
        return value
    def constant(_):
        raise ValueError("non-JSON numeric constant")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_int=number, parse_float=lambda s: number(s, True), parse_constant=constant)
    except (UnicodeError, RecursionError) as error:
        raise ValueError("metadata decoding") from error
    nodes = 0
    def walk(item, depth):
        nonlocal nodes
        nodes += 1
        need(nodes <= 4096, "metadata nodes")
        container = type(item) in (dict, list)
        need(depth < 32 if container else depth <= 32, "metadata depth")
        if type(item) is str:
            need(len(text(item)) <= 8192, "metadata string bytes")
        elif type(item) is list:
            need(len(item) <= 256, "metadata array items")
            for child in item:
                walk(child, depth + 1)
        elif type(item) is dict:
            need(len(item) <= 64, "metadata object members")
            for key, child in item.items():
                need(len(text(key)) <= 128, "metadata object-name bytes")
                walk(child, depth + 1)
    walk(value, 0)
    return value


def invocation_controls():
    # The inherited lowercase UUID grammar restricts both version and variant.
    for version in "12345":
        for variant in "89ab":
            need(UUID.fullmatch(f"123e4567-e89b-{version}2d3-{variant}456-426614174000") is not None,
                 "valid UUID version/variant")
    for value in ["123e4567-e89b-02d3-a456-426614174000",
                  "123e4567-e89b-62d3-a456-426614174000",
                  "123e4567-e89b-42d3-7456-426614174000",
                  "123e4567-e89b-42d3-c456-426614174000",
                  "123E4567-e89b-42d3-a456-426614174000"]:
        need(UUID.fullmatch(value) is None, "malformed UUID grammar control")


def metadata_controls():
    control = metadata(b'{"i":1,"f":1.0,"n":-0.0,"o":{"z":0,"a":1}}')
    need(type(control["i"]) is int and type(control["f"]) is float
         and struct.pack(">d", control["n"]) == struct.pack(">d", -0.0)
         and list(control["o"]) == ["z", "a"], "metadata known-positive types/order")
    for raw in (b'{"x":1,"x":2}', b'{"x":1,"\\u0078":2}', b'NaN', b'1e999'):
        try:
            metadata(raw)
        except ValueError:
            continue
        raise ValueError("metadata negative control survived")


def bounds(overrides):
    valid(type(overrides) is dict, "bounds shape")
    result = dict(MAXIMA)
    for key, value in overrides.items():
        valid(key in result and type(value) is int and 0 < value <= result[key], "tightening-only bound")
        if key in {"digest_bytes", "public_key_bytes", "signature_bytes"}:
            valid(value == result[key], "fixed cryptographic width")
        result[key] = value
    return result


def identifier(value, limits):
    raw = text(value)
    valid(0 < len(raw) <= limits["identifier_bytes"], "identifier bytes")
    if ":" not in value:
        return raw
    scheme, rest = value.split(":", 1)
    valid(re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", scheme) is not None, "URI scheme")
    valid(re.fullmatch(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=])*", value) is not None, "URI bytes")
    valid(value.count("#") <= 1, "one fragment")
    if not rest.startswith("//"):
        valid("[" not in rest and "]" not in rest, "opaque URI brackets")
        return raw
    authority, *tail = re.split(r"[/?#]", rest[2:], maxsplit=1)
    valid(not any(c in (tail[0] if tail else "") for c in "[]"), "URI path brackets")
    valid(authority.count("@") <= 1, "one userinfo delimiter")
    userinfo, host = authority.rsplit("@", 1) if "@" in authority else ("", authority)
    valid(not any(c in userinfo for c in "[]"), "userinfo brackets")
    if host.startswith("["):
        close = host.find("]")
        valid(close >= 0, "IP literal closure")
        try:
            ipaddress.IPv6Address(host[1:close])
        except ipaddress.AddressValueError:
            raise InvalidInput("IPv6 literal") from None
        valid(re.fullmatch(r"(?::[0-9]*)?", host[close + 1:]) is not None, "IP literal suffix")
    else:
        valid(not any(c in host for c in "[]") and host.count(":") <= 1, "host brackets/colon")
        valid(":" not in host or re.fullmatch(r"[0-9]*", host.rsplit(":", 1)[1]) is not None, "numeric port")
    return raw


def operation(value, limits):
    raw = text(value)
    valid(0 < len(raw) <= limits["operation_bytes"] and all(32 <= b <= 126 for b in raw), "operation grammar")
    return raw


def integer(value, limits):
    valid(type(value) is int and -(1 << 63) <= value < (1 << 63)
          and abs(value) <= limits["integer_magnitude"], "symmetric signed-i64 integer")
    return struct.pack(">q", value)


def digest(value, nonzero=False):
    raw = un64(value)
    valid(len(raw) == 32 and (not nonzero or any(raw)), "digest width/nonzero")
    return raw


def field_bytes(facts, limits):
    valid(type(facts) is dict and set(facts) == FACTS, "closed facts shape")
    valid(type(facts["version"]) is int and facts["version"] == 2
          and facts["authorization"] == "not_evaluated", "facts major/marker")
    encoded = {}
    for name in INTEGERS:
        encoded[name] = integer(facts[name], limits)
    valid(facts["issued_at"] < facts["expires_at"] and facts["not_before"] < facts["expires_at"], "coherent three times")
    for name in ("issuer", "grant_id", "matched_audience", "proof_id"):
        encoded[name] = identifier(facts[name], limits)
    valid(type(facts["invocation_id"]) is str and UUID.fullmatch(facts["invocation_id"]) is not None, "lowercase UUID")
    encoded["invocation_id"] = text(facts["invocation_id"])
    for name in ("operation", "artifact_format"):
        encoded[name] = operation(facts[name], limits)
    for name in DIGESTS:
        encoded[name] = digest(facts[name], name in {"grant_hash", "artifact_digest"})
    return [encoded[name] for name in ORDER]


def framed(parts):
    need(all(type(part) is bytes and len(part) < (1 << 64) for part in parts), "actual uint64 frame length")
    need(sum(8 + len(part) for part in parts) < (1 << 64), "actual framed aggregate length")
    return b"".join(struct.pack(">Q", len(part)) + part for part in parts)


def display(names, values):
    return [dict(name=name, bytes_hex=raw.hex(), length_prefix_hex=struct.pack(">Q", len(raw)).hex())
            for name, raw in zip(names, values, strict=True)]


def material(facts, record, overrides, omit=None):
    limits = bounds(overrides)
    pieces = field_bytes(facts, limits)
    valid(type(record) is dict and set(record) == {"record_id", "evaluation_time", "retention"}, "closed record")
    record_values = [identifier(record["record_id"], limits), integer(record["evaluation_time"], limits)]
    retention = record["retention"]
    valid(type(retention) is dict, "closed retention type")
    if retention.get("tag") == "bytes_digest":
        valid(set(retention) == {"tag", "digest"}, "closed bytes retention")
        tag, names, values = b"\0", ["digest"], [digest(retention["digest"], True)]
    else:
        valid(set(retention) == {"tag", "location", "generation"}
              and retention.get("tag") == "immutable_pointer", "closed pointer retention")
        location, generation = text(retention["location"]), text(retention["generation"])
        valid(0 < len(location) <= limits["retention_location_bytes"]
              and 0 < len(generation) <= limits["object_version_bytes"], "opaque pointer limits")
        tag, names, values = b"\1", ["location", "generation"], [location, generation]
    selected = [part for number, part in enumerate(pieces) if number != omit]
    facts_blob, record_blob = framed(selected), framed(record_values)
    total = len(DOMAIN) + 8 + len(facts_blob) + 8 + len(record_blob) + len(tag) + sum(8 + len(v) for v in values)
    need(total < (1 << 64), "aggregate framing overflow before concatenation")
    preimage = DOMAIN + framed([facts_blob, record_blob]) + tag + framed(values)
    output = hashlib.sha256(preimage).digest()
    return dict(fact_fields=display(ORDER, pieces), facts_bytes_hex=facts_blob.hex(),
                record_fields=display(["record_id", "evaluation_time"], record_values), record_bytes_hex=record_blob.hex(),
                retention=dict(tag_hex=tag.hex(), fields=display(names, values)), preimage_hex=preimage.hex(),
                digest_hex=output.hex(), digest_base64url=b64(output), digest_raw=list(output))


def decode_chunks(value):
    if type(value) is list:
        return [decode_chunks(item) for item in value]
    if type(value) is not dict:
        return value
    out = {}
    for key, item in value.items():
        name = key.removesuffix("_chunks") if key.endswith("_hex_chunks") else key
        need(name not in out, "chunk field collision")
        if key.endswith("_hex_chunks"):
            need(type(item) is list and 0 < len(item) <= 256
                 and all(type(s) is str and len(s) <= 4096 and len(s) % 2 == 0
                         and re.fullmatch(r"[0-9a-f]*", s) is not None for s in item), "bounded canonical hex chunks")
            need(sum(map(len, item)) <= 131072, "bounded reconstructed hex")
            out[name] = "".join(item)
        else:
            out[name] = decode_chunks(item)
    return out


def restore(case):
    result = copy.deepcopy(case["input"])
    exact(result, {"facts", "record", "bounds"}, "case input envelope")
    paths = []
    for recipe in case.get("runtime_recipes", []):
        need(type(recipe) is dict, "recipe shape")
        path = recipe.get("path")
        need(type(path) is list and 0 < len(path) <= 32 and path[0] in {"facts", "record", "bounds"}
             and all(type(k) is str for k in path), "closed recipe path")
        need(all(not (path[:len(p)] == p or p[:len(path)] == path) for p in paths), "recipe overlap")
        paths.append(path)
        parent = result
        for key in path[:-1]:
            need(type(parent) is dict and key in parent, "existing recipe ancestor")
            parent = parent[key]
        need(type(parent) is dict and path[-1] in parent and parent[path[-1]] is None, "recipe placeholder")
        kind = recipe.get("kind")
        if kind in {"integer_decimal", "float_lexeme"}:
            exact(recipe, {"path", "kind", "value"}, "numeric recipe")
            token = recipe["value"]
            need(type(token) is str and len(token) <= 64, "finite numeric recipe")
            if kind == "integer_decimal":
                need(re.fullmatch(r"-?(?:0|[1-9][0-9]*)", token) is not None and token != "-0", "integer recipe grammar")
                value = int(token)
            else:
                need(token in {"nan", "inf", "-inf"} or (re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", token) is not None and any(c in token for c in ".eE")), "float recipe grammar")
                value = float(token)
        elif kind == "text_repeat":
            exact(recipe, {"path", "kind", "unit", "count"}, "repeat recipe")
            unit, count = recipe["unit"], recipe["count"]
            need(type(unit) is str and type(count) is int and count >= 0
                 and len(text(unit)) * count <= 65536 and count <= 65536, "finite actual repeated text")
            value = unit * count
        elif kind in {"utf8_text_chunks", "invalid_utf8_text"}:
            expected = {"path", "kind", "hex_chunks"} | ({"python_decode"} if kind == "invalid_utf8_text" else set())
            exact(recipe, expected, "UTF-8 recipe")
            chunks = recipe["hex_chunks"]
            need(type(chunks) is list and 0 < len(chunks) <= 256
                 and all(type(s) is str and len(s) <= 4096 and len(s) % 2 == 0
                         and re.fullmatch(r"[0-9a-f]*", s) is not None for s in chunks), "UTF-8 recipe chunks")
            need(sum(map(len, chunks)) <= 131072, "finite actual text bytes")
            raw = bytes.fromhex("".join(chunks))
            if kind == "invalid_utf8_text":
                need(recipe["python_decode"] == "utf-8-surrogatepass", "explicit malformed Unicode recipe")
                value = raw.decode("utf-8", "surrogatepass")
            else:
                value = raw.decode("utf-8")
        elif kind == "raw_bytes":
            exact(recipe, {"path", "kind", "base64url"}, "raw byte recipe")
            value = un64(recipe["base64url"])
            need(len(value) <= 65536, "finite actual bytes")
        else:
            raise ValueError("unknown recipe kind")
        parent[path[-1]] = value
    return result


def checked_name(name):
    need(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.json", name) is not None, "indexed JSON basename")
    return name


def inputs(index_path, pin, roster_path):
    raw = index_path.read_bytes()
    need(re.fullmatch(r"[0-9a-f]{64}", pin) is not None and sha(raw) == pin, "caller-supplied shared index pin")
    index, roster = metadata(raw), metadata(roster_path.read_bytes())
    exact(roster, {"arrivals", "case_files", "encoder_control_files", "relations_file", "preserve", "recovery_metadata"}, "explicit family/baseline roster")
    for key in ("arrivals", "case_files", "encoder_control_files"):
        need(type(roster[key]) is list and roster[key] and all(type(n) is str for n in roster[key]), "file family list")
    families = roster["arrivals"] + roster["case_files"] + roster["encoder_control_files"] + [roster["relations_file"]]
    need(len(set(families)) == len(families), "disjoint ingestion families")
    need((len(roster["arrivals"]), len(roster["case_files"]), len(roster["encoder_control_files"])) == (2, 18, 1), "complete saved family census")
    preserved = {}
    for row in roster["preserve"]:
        exact(row, {"path", "sha256", "bytes"}, "Recovery preservation row")
        name = checked_name(row["path"])
        need(name not in preserved, "unique Recovery baseline")
        preserved[name] = row
    need(len(preserved) == 8 and set(roster["arrivals"]) <= preserved.keys(), "all eight Recovery data files preserved")
    need(type(roster["recovery_metadata"]) is dict and "files" not in roster["recovery_metadata"]
         and "ingestion" not in roster["recovery_metadata"], "prior Recovery metadata baseline")
    need(set(index) == set(roster["recovery_metadata"]) | {"files", "ingestion"}
         and all(typed_equal(index[key], value) for key, value in roster["recovery_metadata"].items()), "Recovery metadata unchanged")
    ingestion = index["ingestion"]
    exact(ingestion, INGESTION_META, "closed ingestion metadata")
    for key in ("case_files", "encoder_control_files", "relations_file"):
        need(ingestion[key] == roster[key], "index/explicit ingestion roster agree")
    expected_counts = dict(case_count=278, valid_count=108, invalid_count=170, verified_context_count=32,
                           encoder_control_count=17, relation_count=37)
    need(all(type(ingestion[k]) is int and ingestion[k] == n for k, n in expected_counts.items()), "complete ingestion counts")
    need(ingestion["integer_encoding"] == "signed-int64-big-endian-after-symmetric-magnitude"
         and ingestion["length_encoding"] == "uint64-big-endian"
         and typed_equal(ingestion["maximum_preimage_bytes"], {"inline": 3298, "pointer": 11978}), "encoding/maxima metadata")
    need(ingestion["saved_reference_sha256"] == sha(Path(__file__).read_bytes()), "tracked saved-reference source identity")
    files, seen = {}, set()
    for row in index["files"]:
        exact(row, {"path", "sha256", "bytes"}, "shared indexed row")
        name = checked_name(row["path"])
        need(name not in seen, "unique indexed path")
        seen.add(name)
        path = index_path.parent / name
        need(path.resolve().parent == index_path.parent.resolve(), "corpus file stays inside corpus directory")
        data = path.read_bytes()
        need(type(row["bytes"]) is int and len(data) == row["bytes"] <= 65536
             and sha(data) == row["sha256"], "indexed bytes/digest")
        if name in preserved:
            need(typed_equal(row, preserved[name]), "Recovery baseline bytes/digest")
        files[name] = (data, metadata(data))
    need(seen == set(families) | preserved.keys() and len(seen) == 28, "complete shared data roster")
    return index, roster, files


def provenance(case, values, arrivals, verified, node, reference):
    source = case["facts_provenance"]
    need(type(source) is dict, "facts provenance")
    if source.get("kind") == "verified_arrival":
        need(set(source) <= {"kind", "arrival_id", "expected_overrides"}
             and {"kind", "arrival_id"} <= set(source), "verified provenance shape")
        overrides = source.get("expected_overrides", {})
        need(type(overrides) is dict and set(overrides) <= {"evaluation_time", "clock_skew"}, "explicit verification-context override")
        key = (source["arrival_id"], json.dumps(overrides, sort_keys=True, allow_nan=False))
        if key not in verified:
            arrival = copy.deepcopy(arrivals[source["arrival_id"]])
            arrival["expected"].update(overrides)
            verified[key] = reference.verify_arrival(node, arrival)
        need(typed_equal(values["facts"], verified[key]), "actual verified public arrival facts")
        return False
    need(source.get("kind") == "constructed_value_contract"
         and {"kind", "base_arrival_id", "purpose"} <= set(source)
         and set(source) <= {"kind", "base_arrival_id", "purpose", "changed_fields", "subject_fields"}, "constructed provenance shape")
    need(("changed_fields" in source) != ("subject_fields" in source), "one provenance annotation meaning")
    name = "changed_fields" if "changed_fields" in source else "subject_fields"
    fields = source[name]
    need(type(fields) is list and len(set(fields)) == len(fields)
         and all(type(f) is str and 0 < len(text(f)) <= 128 for f in fields), "facts annotation fields: " + case["id"])
    facts = values["facts"]
    baseline = arrivals[source["base_arrival_id"]]["facts"]
    changed = sorted(k for k in baseline.keys() | facts.keys()
                     if k not in baseline or k not in facts or not typed_equal(baseline[k], facts[k])) if type(facts) is dict else []
    if name == "changed_fields":
        need(sorted(fields) == changed, "nonminimal changed_fields: rename this annotation to subject_fields; do not alter vector bytes")
    if case["id"].startswith("constructed-field-"):
        field = case["id"].removeprefix("constructed-field-")
        need(name == "changed_fields" and field in ORDER and changed == fields == [field], "exact IR-4 single-field contrast")
        return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--index-sha256", required=True)
    parser.add_argument("--family-roster", required=True, type=Path)
    parser.add_argument("--arrival-reference", required=True, type=Path)
    args = parser.parse_args()
    metadata_controls()
    invocation_controls()
    index, roster, files = inputs(args.index, args.index_sha256, args.family_roster)
    reference_raw = args.arrival_reference.read_bytes()
    need(args.arrival_reference.name == "detached_artifact_digest_reference.py"
         and sha(reference_raw) == index["builder_sha256"], "unchanged tracked public-arrival reference")
    spec = importlib.util.spec_from_file_location("tracked_public_arrival_reference", args.arrival_reference)
    reference = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reference)
    arrivals, cases, controls = {}, [], []
    for name in roster["arrivals"]:
        need(type(files[name][1]) is list, "arrival array")
        for arrival in files[name][1]:
            need(arrival["id"] not in arrivals, "unique arrival ID")
            arrivals[arrival["id"]] = arrival
    for name in roster["case_files"]:
        need(type(files[name][1]) is list, "case array")
        cases.extend(files[name][1])
    for name in roster["encoder_control_files"]:
        need(type(files[name][1]) is list, "omission array")
        controls.extend(files[name][1])
    relations = files[roster["relations_file"]][1]
    need((len(arrivals), len(cases), len(controls), len(relations)) == (31, 278, 17, 37), "saved input census")
    limits = bounds({})
    for value, wanted in (("urn:example:value%20ok", True), ("http://user:password@host.test/path", True),
                          ("plain-☃", True), ("plain\0identifier", True), ("http://", True), ("http:///path", True),
                          ("urn:example:[value]", False), ("urn:example:#x#y", False),
                          ("http://[not-ipv6]/", False), ("http://[::1]tail/", False),
                          ("http://host.test:bad/", False), ("http://user@@host.test/", False)):
        try:
            identifier(value, limits)
            accepted = True
        except InvalidInput:
            accepted = False
        need(accepted is wanted, "known-positive/negative house identifier control")
    verified, outputs, lookup, computed_values = {}, {}, {}, {}
    counts = dict(valid=0, invalid_native=0, raw=0, recipes=0, exact_single_fields=0, subject_fields=0)
    maxima = {"inline": 0, "pointer": 0}
    node = reference.NodeJcs()
    try:
        for name, arrival in arrivals.items():
            facts = reference.verify_arrival(node, arrival)
            need(typed_equal(facts, arrival["facts"]) and set(facts) == FACTS, "all18 real verified facts")
            verified[(name, "{}")] = facts
        for case in cases:
            need(case["id"] not in lookup, "unique case ID")
            lookup[case["id"]] = case
            expected = case["expected"]
            need(type(expected) is dict and expected.get("sdk_execution", "not_executed") == "not_executed", "reference vectors make no SDK execution claim")
            if case.get("surface") == "json_boundary_before_ingestion":
                exact(case, {"id", "surface", "raw_json_base64url", "expected"}, "raw case shape")
                try:
                    metadata(un64(case["raw_json_base64url"]))
                except ValueError:
                    need(expected["verdict"] == "invalid", "raw refusal expectation")
                    counts["raw"] += 1
                    continue
                raise ValueError("raw duplicate JSON accepted")
            need("surface" not in case, "unmaterialized framing is excluded from executed records")
            need({"id", "facts_provenance", "input", "expected"} <= set(case)
                 and set(case) <= {"id", "facts_provenance", "input", "expected", "runtime_recipes", "retained_bytes_recipe"}, "native case envelope")
            values = restore(case)
            counts["exact_single_fields"] += provenance(case, values, arrivals, verified, node, reference)
            counts["subject_fields"] += "subject_fields" in case["facts_provenance"]
            counts["recipes"] += bool(case.get("runtime_recipes"))
            try:
                actual = material(values["facts"], values["record"], values["bounds"])
            except InvalidInput:
                need(expected["verdict"] == "invalid", "native refusal expectation")
                counts["invalid_native"] += 1
                continue
            need(expected["verdict"] == "valid" and typed_equal(actual, decode_chunks(expected["material"])), "all saved material fields and bytes")
            counts["valid"] += 1
            outputs[case["id"]] = actual["digest_hex"]
            computed_values[case["id"]] = values
            form = "inline" if values["record"]["retention"]["tag"] == "bytes_digest" else "pointer"
            maxima[form] = max(maxima[form], len(bytes.fromhex(actual["preimage_hex"])))
            if "retained_bytes_recipe" in case:
                recipe = case["retained_bytes_recipe"]
                retained = un64(arrivals[recipe["arrival_artifact_id"]]["artifact_base64url"]) if "arrival_artifact_id" in recipe else un64(recipe["base64url"])
                need(0 < len(retained) <= MAXIMA["artifact_bytes"], "actual retained bytes")
                need(recipe["digest_spelling"] in {"plain_sha256_demonstration", "profile_artifact"}, "retained digest spelling")
                prefix = b"" if recipe["digest_spelling"] == "plain_sha256_demonstration" else ARTIFACT_DOMAIN
                need(b64(hashlib.sha256(prefix + retained).digest()) == values["record"]["retention"]["digest"], "actual retained-byte construction")
    finally:
        node.close()
    need(counts == dict(valid=108, invalid_native=168, raw=2, recipes=22,
                        exact_single_fields=16, subject_fields=26), "complete native/annotation accounting")
    need(len(verified) == 32 and maxima == {"inline": 3298, "pointer": 11978}, "all contexts and materialized maxima")
    omitted = set()
    for saved in controls:
        control = decode_chunks(saved)
        exact(control, {"id", "case_id", "field", "transformation", "facts_provenance", "mutated_facts_bytes_hex",
                        "mutated_preimage_hex", "mutated_digest_hex", "relation"}, "omission control shape")
        need(control["transformation"] == "omit_framed_fact" and control["facts_provenance"] == "constructed_value_contract"
             and control["field"] in ORDER and control["field"] not in omitted and control["relation"] == "different", "honest unique omission")
        omitted.add(control["field"])
        value = computed_values[control["case_id"]]
        need(lookup[control["case_id"]]["facts_provenance"]["kind"] == "constructed_value_contract", "omission value provenance")
        result = material(value["facts"], value["record"], value["bounds"], omit=ORDER.index(control["field"]))
        need(result["facts_bytes_hex"] == control["mutated_facts_bytes_hex"]
             and result["preimage_hex"] == control["mutated_preimage_hex"]
             and result["digest_hex"] == control["mutated_digest_hex"] != outputs[control["case_id"]], "exact omitted-field material/hash")
    need(omitted == set(ORDER), "all17 omissions")
    for relation in relations:
        exact(relation, {"left", "right", "relation"}, "relation shape")
        need(relation["relation"] in {"equal", "different"}
             and ((outputs[relation["left"]] == outputs[relation["right"]]) == (relation["relation"] == "equal")), "all saved output relations")
    need(not any(name.startswith("bounded_authority_verifier") for name in sys.modules), "no SDK imports")
    need(sha(args.index.read_bytes()) == args.index_sha256 and args.arrival_reference.read_bytes() == reference_raw,
         "index and tracked arrival reference stayed unchanged")
    for name, (raw, _) in files.items():
        need((args.index.parent / name).read_bytes() == raw, "all corpus files remained byte-identical")
    print(json.dumps(dict(state="saved-vectors-verified", index_sha256=args.index_sha256,
                          saved_reference_sha256=sha(Path(__file__).read_bytes()), arrival_reference_sha256=sha(reference_raw),
                          arrivals_verified=31, contexts_verified=32, counts=counts, omissions=17, relations=37,
                          maximum_preimage_bytes=maxima, recovery_files_preserved=8,
                          historical_uint64_allocation="unmaterialized/not_executed; excluded", sdk_execution="not_executed"), sort_keys=True))


if __name__ == "__main__":
    main()
