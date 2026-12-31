"""Pinned independent query corpus, including recorded engine-origin rows; no regeneration."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

import pytest

from bounded_authority_verifier import (
    Err,
    InvalidError,
    JArray,
    JBool,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    Ok,
    base64url_encode,
    bounds_new,
    jcs_encode,
    request_digest_v2,
    typed_project,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier import query_projection as query
from bounded_authority_verifier.digest import _request_jcs
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT

ROOT = CORPUS_ROOT / "application-profiles/query-projection"
INDEX_SHA256 = "c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec"
FILES = {f"projection-cases-{letter}.json" for letter in "abcdef"} | {"relations.json"}
FIELDS = {"resource", "field", "arguments", "filter", "selections", "sort", "page"}


def _hex(chunks: list[str]) -> bytes:
    assert type(chunks) is list and all(type(chunk) is str for chunk in chunks)
    return bytes.fromhex("".join(chunks))


def _load() -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    assert {entry.name for entry in ROOT.iterdir()} == FILES | {"index.json"}
    assert all(entry.is_file() for entry in ROOT.iterdir())
    index_bytes = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(index_bytes).hexdigest() == INDEX_SHA256
    # Hash-pinned trusted metadata only. Raw Decode bytes never enter this decoder.
    index = json.loads(index_bytes)
    assert set(index) == {
        "artifact_format",
        "reference_source_sha256",
        "independent_digest_reference_sha256",
        "input_schema_sha256",
        "files",
        "case_count",
        "counts",
        "relation_count",
        "engine_capture_receipt_sha256",
        "engine_origin_count",
    }
    assert index["artifact_format"] == "io.bounded-authority/query-projection"
    assert index["case_count"] == 152
    assert index["counts"] == {"valid": 69, "invalid": 80, "construction_refusal": 3}
    assert index["relation_count"] == 31
    assert len(bytes.fromhex(index["engine_capture_receipt_sha256"])) == 32
    assert index["engine_origin_count"] == 8
    assert len(index["files"]) == len(FILES)
    contents: dict[str, Any] = {}
    for entry in index["files"]:
        assert set(entry) == {"path", "bytes", "sha256"}
        name = entry["path"]
        assert name in FILES and name not in contents
        raw = (ROOT / name).read_bytes()
        assert len(raw) == entry["bytes"] and len(raw) <= 65536
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
        contents[name] = json.loads(raw)
    assert set(contents) == FILES
    cases = []
    for letter in "abcdef":
        wrapper = contents[f"projection-cases-{letter}.json"]
        assert type(wrapper) is dict and set(wrapper) == {"cases"}
        cases.extend(wrapper["cases"])
    assert len(cases) == 152 and len({row["id"] for row in cases}) == 152
    assert Counter(row["expected"]["verdict"] for row in cases) == index["counts"]
    for row in cases:
        assert set(row) == {
            "id",
            "surface",
            "bounds",
            "configured_operation",
            "origin",
            "obligation_class",
            "input_json_hex_chunks",
            "runtime_recipes",
            "expected",
        }
        origin = row["origin"]
        if origin["kind"] == "constructed_table":
            assert set(origin) == {"kind"}
        else:
            assert origin["kind"] == "engine_capture" and set(origin) == {"kind", "capture_id"}
            assert row["id"] == "engine-" + origin["capture_id"]
    engine_ids = [
        row["origin"]["capture_id"] for row in cases if row["origin"]["kind"] == "engine_capture"
    ]
    assert len(engine_ids) == len(set(engine_ids)) == 8
    relations = contents["relations.json"]
    assert len(relations) == 31
    return cases, relations


def _restore(row: dict[str, Any]) -> dict[str, Any]:
    # Ordinary metadata parsing preserves integer/float tags and member insertion order.
    value = json.loads(_hex(row["input_json_hex_chunks"]))
    paths: list[tuple[Any, ...]] = []
    for recipe in row["runtime_recipes"]:
        assert set(recipe) == {"path", "kind", "value"}
        path = tuple(recipe["path"])
        assert path and all(path[: len(old)] != old and old[: len(path)] != path for old in paths)
        paths.append(path)
        owner = value
        for segment in path[:-1]:
            owner = owner[segment]
        if recipe["kind"] == "float_lexeme":
            restored = float(recipe["value"])
        elif recipe["kind"] == "integer_decimal":
            restored = int(recipe["value"], 10)
        elif recipe["kind"] == "string_code_points":
            restored = "".join(chr(point) for point in recipe["value"])
        else:
            raise AssertionError("unhandled corpus recipe")
        owner[path[-1]] = restored
    return value


def _descriptor(value: dict[str, Any]) -> tuple[Any, ...]:
    kind = value["kind"]
    if kind == "null":
        assert set(value) == {"kind"}
        return ("null",)
    if kind == "list":
        assert set(value) == {"kind", "items"}
        return ("list", [_descriptor(item) for item in value["items"]])
    if kind == "object":
        assert set(value) == {"kind", "members"}
        return ("object", _members(value["members"]))
    assert set(value) in ({"kind", "value"}, {"kind"})
    tag = "enum" if kind == "enumeration" else kind
    # Preserve the original missing payload, unknown variant and native scalar type.
    return (tag, value["value"]) if "value" in value else (tag,)


def _members(value: list[Any]) -> list[Any]:
    assert type(value) is list
    return [(name, _descriptor(item)) for name, item in value]


def _filter(value: list[Any]) -> list[Any]:
    assert type(value) is list
    parts = list(value)
    if not parts:
        return parts
    if parts[0] in ("and", "or") and len(parts) >= 2:
        parts[1] = [_filter(child) for child in parts[1]]
    elif parts[0] == "not" and len(parts) >= 2:
        parts[1] = _filter(parts[1])
    elif parts[0] == "in" and len(parts) >= 3:
        parts[2] = [_descriptor(item) for item in parts[2]]
    elif parts[0] in {"eq", "ne", "lt", "lte", "gt", "gte"} and len(parts) >= 3:
        parts[2] = _descriptor(parts[2])
    return parts


def _source(value: dict[str, Any], module: Any = query) -> Any:
    # No generic JSON round-trip, inferred Float coercion or replacement malformed DTO.
    fields = dict(value)
    if "arguments" in fields:
        fields["arguments"] = _members(fields["arguments"])
    if "filter" in fields:
        fields["filter"] = _filter(fields["filter"])
    return module.NormalizedQuery(**fields)


def _tagged(value: Any, *, pairs: bool = False) -> Any:
    assert type(value) is list and len(value) in (1, 2)
    tag = value[0]
    if tag == "null":
        assert len(value) == 1
        return JNull()
    assert len(value) == 2
    payload = value[1]
    if tag == "boolean":
        assert type(payload) is bool
        return JBool(payload)
    if tag == "integer":
        assert type(payload) is int
        return JInt(payload)
    if tag == "float":
        assert type(payload) in (int, float)
        return JFloat(float(payload))  # Explicit saved tag, never guessed from numeric value.
    if tag == "string":
        return JString(payload.encode("utf-8"))
    if tag == "array":
        return JArray(tuple(_tagged(item, pairs=pairs) for item in payload))
    assert tag == "object"
    members = payload if pairs else list(payload.items())
    assert len(members) == len({name for name, _ in members})
    return JObject({name: _tagged(item, pairs=pairs) for name, item in members})


def _ok(result: Any) -> Any:
    assert isinstance(result, Ok), result
    return result.value


def _deny(result: Any) -> None:
    assert isinstance(result, Err), result
    assert str(result.error) == "invalid" and not hasattr(result, "value")


def test_independent_candidate_cases_and_relations() -> None:
    cases, relations = _load()
    counts: Counter[str] = Counter()
    observations: dict[str, dict[str, Any]] = {}
    constructor_ids: list[str] = []
    # Real public constructors have a positive control before any native construction refusal.
    _unwrap(bounds_new({}))
    _source(_restore(cases[0]))
    for row in cases:
        case_id = row["id"]
        try:
            expected = row["expected"]
            if expected["verdict"] == "construction_refusal":
                assert row["surface"] == "project"
                with pytest.raises(InvalidError):
                    _unwrap(bounds_new(row["bounds"]))
                counts["bounds_constructor_refusal"] += 1
                print(f"CASE {case_id} public_Bounds_constructor_refusal; Project_not_called")
                continue
            bounds = _unwrap(bounds_new(row["bounds"]))
            original = _restore(row)
            if row["surface"] == "project":
                if set(original) != FIELDS:
                    assert row["obligation_class"] == "runtime_or_static"
                    assert expected["verdict"] == "invalid"
                    with pytest.raises(TypeError):
                        _source(original)
                    counts["dto_constructor_refusal"] += 1
                    constructor_ids.append(case_id)
                    print(
                        f"CASE {case_id} public_NormalizedQuery_constructor_refusal; Project_not_called"
                    )
                    continue
                result = query.project_query(_source(original), bounds)
                counts["project_api"] += 1
            elif row["surface"] == "artifact":
                result = query.query_artifact(
                    _tagged(original["runtime_algebra"], pairs=True), bounds
                )
                counts["artifact_primary_api"] += 1
            else:
                assert row["surface"] == "decode" and set(original) == {"raw_hex"}
                # Reconstruct exact bytes; do not parse or sanitize before the real Decode API.
                result = query.decode_query_artifact(bytes.fromhex(original["raw_hex"]), bounds)
                counts["decode_primary_api"] += 1
            if expected["verdict"] == "invalid":
                _deny(result)
                counts["primary_api_invalid"] += 1
                print(f"CASE {case_id} {row['surface']}_api_refusal")
                continue
            assert expected["verdict"] == "valid" and row["surface"] in {"project", "decode"}
            output = _ok(result)
            counts["primary_api_valid"] += 1
            expected_output = _tagged(json.loads(_hex(expected["projected_typed_json_hex_chunks"])))
            assert output == expected_output
            projection = _unwrap(jcs_encode(_unwrap(typed_project(output))))
            assert projection == _hex(expected["projection_jcs_hex_chunks"])
            observations[case_id] = {"projection": projection}
            request = expected["configured_request"]
            counts["configured_request_api"] += 1
            if request["verdict"] == "invalid":
                with pytest.raises(InvalidError):
                    _unwrap(request_digest_v2(row["configured_operation"], output, bounds))
                counts["configured_request_refusal"] += 1
            else:
                assert request["verdict"] == "valid"
                preimage = _request_jcs(row["configured_operation"], output, bounds)
                assert preimage == _hex(request["preimage_hex_chunks"])
                digest = _unwrap(request_digest_v2(row["configured_operation"], output, bounds))
                assert digest.hex() == request["digest_hex"]
                assert (
                    _unwrap(base64url_encode(digest)).decode("ascii") == request["digest_base64url"]
                )
            material = query.query_artifact(output, bounds)
            counts["artifact_followup_api"] += 1
            if expected["artifact"]["verdict"] == "invalid":
                _deny(material)
                assert expected["decode_artifact"]["verdict"] == "not_invoked"
                counts["artifact_followup_refusal"] += 1
                # No admitted artifact exists, so no generated Decode call is counted or skipped.
                print(
                    f"CASE {case_id} {row['surface']}_api_valid artifact_api_refusal; generated_Decode_not_invoked"
                )
                continue
            raw = _ok(material)
            assert raw == _hex(expected["artifact_hex_chunks"])
            assert _unwrap(base64url_encode(raw)).decode("ascii") == "".join(
                expected["artifact_base64url_chunks"]
            )
            digest = _ok(artifact.artifact_digest(raw, bounds))
            assert digest.hex() == expected["artifact_digest_hex"]
            assert (
                _unwrap(base64url_encode(digest)).decode("ascii")
                == expected["artifact_digest_base64url"]
            )
            counts["artifact_domain_digest_api"] += 1
            assert expected["decode_artifact"]["verdict"] == "valid"
            assert _ok(query.decode_query_artifact(raw, bounds)) == output
            counts["decode_followup_api"] += 1
            observations[case_id].update(artifact=raw, artifact_digest=digest)
            print(f"CASE {case_id} {row['surface']}_api_valid artifact_api_valid decode_api_valid")
        except Exception as error:
            raise AssertionError(f"independent corpus case {case_id}: {error}") from error
    for relation in relations:
        assert set(relation) == {"kind", "left", "right"}
        left, right = observations[relation["left"]], observations[relation["right"]]
        if relation["kind"] == "projection_equal":
            assert left["projection"] == right["projection"], relation
        else:
            assert relation["kind"] in {"equal", "unequal"}
            equality = relation["kind"] == "equal"
            for field in ("projection", "artifact", "artifact_digest"):
                assert (left[field] == right[field]) is equality, (relation, field)
        counts["relations"] += 1
    assert counts["project_api"] == 110
    assert counts["artifact_primary_api"] == 11 and counts["decode_primary_api"] == 20
    assert counts["primary_api_valid"] == 69 and counts["primary_api_invalid"] == 72
    assert counts["bounds_constructor_refusal"] == 3 and counts["dto_constructor_refusal"] == 8
    assert counts["relations"] == 31
    assert counts["artifact_followup_api"] == 69 and counts["artifact_followup_refusal"] == 6
    assert counts["decode_followup_api"] == counts["artifact_domain_digest_api"] == 63
    assert counts["configured_request_api"] == 69 and counts["configured_request_refusal"] == 1
    print("NATIVE_COUNTS", dict(sorted(counts.items())))
    print("DTO_CONSTRUCTOR_IDS", constructor_ids)
    print("COMPILER_CONTROLS=0 native_scalar_constructor_refusals=0 engine_origin=8")
