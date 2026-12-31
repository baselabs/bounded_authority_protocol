"""Pinned independent recovery vectors, using facts from actual artifact verification."""

from __future__ import annotations

import base64
import copy
import functools
import hashlib
import json
from dataclasses import fields
from typing import Any

import pytest

from bounded_authority_verifier import (
    Bounds,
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
    jcs_encode,
    json_decode,
    typed_project,
    v2,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.facts import ArtifactFacts
from corpus_support import ROOT as CORPUS_ROOT

ROOT = CORPUS_ROOT / "application-profiles/detached-artifact-digests"
INDEX_SHA256 = "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"
PREFIX = b"BAP-ARTIFACT-PROOF\x00RECOVERY\x00"
MATERIAL = {
    "request_jcs_hex",
    "preimage_hex",
    "fingerprint_hex",
    "fingerprint_base64url",
    "fingerprint_raw",
}
DIGESTS = {
    "issuer_key_fingerprint",
    "holder_thumbprint",
    "grant_hash",
    "request_hash",
    "artifact_digest",
}
FACT_NAMES = (
    "version",
    "issuer",
    "grant_id",
    "issuer_key_fingerprint",
    "holder_thumbprint",
    "matched_audience",
    "issued_at",
    "not_before",
    "expires_at",
    "proof_id",
    "invocation_id",
    "operation",
    "grant_hash",
    "request_hash",
    "proof_issued_at",
    "artifact_digest",
    "artifact_format",
    "authorization",
)


def un64(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    assert base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == value
    return raw


def tagged(value: Any) -> Any:
    if value is None:
        return JNull()
    if type(value) is bool:
        return JBool(value)
    if type(value) is int:
        return JInt(value)
    if type(value) is float:
        return JFloat(value)
    if type(value) is str:
        return JString(value.encode("utf-8", "surrogatepass"))
    if type(value) is list:
        return JArray(tuple(tagged(member) for member in value))
    assert type(value) is dict
    return JObject({key: tagged(member) for key, member in value.items()})


def metadata(raw: bytes) -> Any:
    # Enforce actual SDK defaults before any programmatic malformed input is reconstructed.
    _unwrap(json_decode(raw))
    return json.loads(raw)


@functools.lru_cache(maxsize=1)
def load_corpus() -> dict[str, Any]:
    raw = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == INDEX_SHA256
    index = metadata(raw)
    assert index["profile"] == "bap-detached-artifact-digests"
    assert index["private_material_tracked"] is False
    expected_files = {
        "relations.json",
        *(f"arrivals-{n}.json" for n in range(1, 3)),
        *(f"recovery-cases-{n}.json" for n in range(1, 7)),
        *(f"ingestion-cases-{n}.json" for n in range(1, 19)),
        "encoder-controls-1.json",
        "ingestion-relations.json",
    }
    assert (
        len(index["files"]) == 29 and {entry["path"] for entry in index["files"]} == expected_files
    )
    arrivals: dict[str, Any] = {}
    cases: dict[str, Any] = {}
    relations = []
    for entry in index["files"]:
        assert set(entry) == {"path", "sha256", "bytes"}
        data = (ROOT / entry["path"]).read_bytes()
        assert len(data) == entry["bytes"] <= 65536
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]
        values = metadata(data)
        assert type(values) is list
        if entry["path"].startswith("arrivals-"):
            for arrival in values:
                assert arrival["id"] not in arrivals
                assert set(arrival) == {
                    "id",
                    "expected",
                    "facts",
                    "grant_compact",
                    "proof_compact",
                    "artifact_base64url",
                }
                arrivals[arrival["id"]] = arrival
        elif entry["path"].startswith("recovery-cases-"):
            for case in values:
                assert case["id"] not in cases
                cases[case["id"]] = case
        elif entry["path"] == "relations.json":
            relations = values
        else:
            assert (
                entry["path"].startswith(("ingestion-cases-", "encoder-controls-"))
                or entry["path"] == "ingestion-relations.json"
            )
    assert len(arrivals) == index["arrival_count"] == 31
    assert len(cases) == index["case_count"] == 134
    assert len(relations) == index["relation_count"] == 26
    return {"arrivals": arrivals, "cases": cases, "relations": relations, "results": {}}


@functools.lru_cache(maxsize=1)
def verified_corpus() -> dict[str, Any]:
    data = load_corpus()
    verified: dict[str, ArtifactFacts] = {}
    for name, arrival in data["arrivals"].items():
        expected = arrival["expected"]
        wanted = artifact.ExpectedArtifact(
            trusted_issuer=v2.TrustedIssuer(
                expected["trusted_issuer"]["key_id"], un64(expected["trusted_issuer"]["public_key"])
            ),
            issuer=expected["issuer"],
            audience=expected["audience"],
            invocation_id=expected["invocation_id"],
            operation=expected["operation"],
            cast_arguments=tagged(expected["cast_arguments"]),
            artifact_digest=un64(expected["artifact_digest"]),
            artifact_format=expected["artifact_format"],
            evaluation_time=expected["evaluation_time"],
            clock_skew=expected["clock_skew"],
            proof_max_age=expected["proof_max_age"],
            nonce=v2.NonceNotRequired()
            if expected["nonce"] is None
            else v2.NonceRequired(expected["nonce"]),
        )
        digest = artifact.artifact_digest(un64(arrival["artifact_base64url"]))
        assert isinstance(digest, Ok) and digest.value == wanted.artifact_digest, name
        result = artifact.check_envelope(
            arrival["grant_compact"].encode(), arrival["proof_compact"].encode(), wanted
        )
        assert isinstance(result, Ok), name
        assert set(arrival["facts"]) == set(FACT_NAMES)
        for field in FACT_NAMES:
            value = arrival["facts"][field]
            assert getattr(result.value, field) == (un64(value) if field in DIGESTS else value), (
                name,
                field,
            )
        verified[name] = result.value
    data["verified_facts"] = verified
    return data


def restored(encoded: dict[str, Any]) -> dict[str, Any]:
    case = copy.deepcopy(encoded)
    for mutation in encoded.get("programmatic_mutations", []):
        assert set(mutation) == {"path", "kind", "value"}
        kind, value = mutation["kind"], mutation["value"]
        if kind == "integer_decimal":
            native = int(value)
        elif kind == "float_lexeme":
            native = float(value)
        elif kind == "string_code_points":
            native = "".join(chr(codepoint) for codepoint in value)
        else:
            assert kind == "utf8_hex_chunks"
            native = bytes.fromhex("".join(value)).decode("utf-8")
        target = case
        assert mutation["path"][0] in {"members", "context", "facts_overrides", "bounds"}
        for segment in mutation["path"][:-1]:
            target = target[segment]
        target[mutation["path"][-1]] = native
    if "runtime_argument" in case:
        assert set(case["runtime_argument"]) == {"float_lexeme"}
        value = float(case["runtime_argument"]["float_lexeme"])
        case["members"]["cast_arguments"] = value
        case["context"]["cast_arguments"] = value
    return case


def record(record_type: type[Any], values: dict[str, Any]) -> Any:
    names = (
        set(FACT_NAMES) if record_type is ArtifactFacts else {f.name for f in fields(record_type)}
    )
    if set(values) == names:
        return record_type(**values)
    # Slotted facts cannot carry extra fields. An actual subtype can; the API must refuse it.
    if record_type is ArtifactFacts and set(values) - names:

        class ExtraFacts(ArtifactFacts):
            pass

        record_type = ExtraFacts
    value = object.__new__(record_type)
    for name, member in values.items():
        storage = "_" + name if issubclass(record_type, ArtifactFacts) and name in names else name
        object.__setattr__(value, storage, member)
    return value


def inputs(
    module: Any, data: dict[str, Any], encoded: dict[str, Any]
) -> tuple[Any, Any, Any, Bounds]:
    case = restored(encoded)
    members, context = case["members"], case["context"]
    for values in (members, context):
        if "cast_arguments" in values:
            values["cast_arguments"] = tagged(values["cast_arguments"])
    for name in ("grant_hash", "artifact_digest"):
        if name in members and type(members[name]) is str:
            members[name] = un64(members[name])
    actual = data["verified_facts"][case["arrival_id"]]
    facts = {field: getattr(actual, field) for field in FACT_NAMES}
    for name, value in case.get("facts_overrides", {}).items():
        facts[name] = un64(value) if name in DIGESTS and type(value) is str else value
    if "remove_fact" in case:
        del facts[case["remove_fact"]]
    if "remove_member" in case:
        assert case["remove_member"] not in members
    return (
        record(module.RecoveryMembers, members),
        record(ArtifactFacts, facts),
        record(module.RecoveryContext, context),
        Bounds(case["bounds"]),
    )


def result(module: Any, data: dict[str, Any], case: dict[str, Any], surface: str) -> Any:
    key = (module.__name__, case["id"], surface)
    if key not in data["results"]:
        members, facts, context, bounds = inputs(module, data, case)
        data["results"][key] = (
            module.recovery_fingerprint(members, bounds)
            if surface == "members"
            else module.recovery_fingerprint_for_facts(facts, context, bounds)
        )
    return data["results"][key]


def assert_material(
    data: dict[str, Any], case: dict[str, Any], surface: str, expected: dict[str, Any]
) -> None:
    assert set(expected) == MATERIAL
    members, facts, context, bounds = inputs(artifact, data, case)
    if surface == "facts":
        members = artifact.RecoveryMembers(
            context.authority_scope,
            context.caller_identity,
            facts.invocation_id,
            facts.grant_hash,
            facts.artifact_digest,
            facts.artifact_format,
            facts.operation,
            context.cast_arguments,
        )
    p = _unwrap(
        jcs_encode(
            JArray(
                (
                    JString(members.operation.encode()),
                    _unwrap(typed_project(members.cast_arguments)),
                )
            ),
            bounds,
        )
    )
    assert p.hex() == expected["request_jcs_hex"], case["id"]
    pieces = (
        members.authority_scope.encode(),
        members.caller_identity.encode(),
        members.invocation_id.encode(),
        members.grant_hash,
        members.artifact_digest,
        members.artifact_format.encode(),
        p,
    )
    preimage = bytes.fromhex(expected["preimage_hex"])
    assert preimage.startswith(PREFIX)
    cursor = len(PREFIX)
    for piece in pieces:
        size = int.from_bytes(preimage[cursor : cursor + 8], "big")
        cursor += 8
        assert size == len(piece) and preimage[cursor : cursor + size] == piece, case["id"]
        cursor += size
    assert cursor == len(preimage)
    computed = result(artifact, data, case, surface)
    assert isinstance(computed, Ok), (case["id"], surface)
    assert (
        computed.value
        == hashlib.sha256(preimage).digest()
        == bytes.fromhex(expected["fingerprint_hex"])
    )
    assert computed.value == un64(expected["fingerprint_base64url"])
    assert list(computed.value) == expected["fingerprint_raw"]


def rows() -> tuple[tuple[str, str], ...]:
    return tuple(
        (case["id"], surface)
        for case in load_corpus()["cases"].values()
        for surface in (("members", "facts") if case["surface"] == "both" else ("json",))
    )


@pytest.mark.parametrize("case_id,surface", rows())
def test_independent_recovery_case(case_id: str, surface: str) -> None:
    data = verified_corpus()
    case = data["cases"][case_id]
    if surface == "json":
        assert case["surface"] == "json_boundary_before_recovery"
        with pytest.raises(InvalidError):
            _unwrap(json_decode(un64(case["raw_json_base64url"])))
        return
    expected = case["expected"]
    if type(expected[surface]) is str:
        assert expected[surface] == "valid"
        assert_material(data, case, surface, {key: expected[key] for key in MATERIAL})
    elif expected[surface]["verdict"] == "valid":
        assert_material(data, case, surface, expected[surface]["material"])
    else:
        assert expected[surface]["verdict"] == "invalid"
        computed = result(artifact, data, case, surface)
        assert isinstance(computed, Err) and str(computed.error) == "invalid", (case_id, surface)
        assert not hasattr(computed, "value")


@pytest.mark.parametrize(
    "relation,surface",
    [
        (relation, surface)
        for relation in load_corpus()["relations"]
        for surface in ("members", "facts")
    ],
)
def test_independent_relationship(relation: dict[str, str], surface: str) -> None:
    data = verified_corpus()
    left = result(artifact, data, data["cases"][relation["left"]], surface)
    right = result(artifact, data, data["cases"][relation["right"]], surface)
    assert isinstance(left, Ok) and isinstance(right, Ok)
    assert (left.value == right.value) == (relation["relation"] == "equal")


def observations(module: Any, data: dict[str, Any]) -> tuple[tuple[str, str, Any], ...]:
    return tuple(
        (case["id"], surface, (computed.value if isinstance(computed, Ok) else None))
        for case in data["cases"].values()
        if case["surface"] == "both"
        for surface in ("members", "facts")
        for computed in (result(module, data, case, surface),)
    )


def test_independent_corpus_accounting_and_numeric_metadata() -> None:
    data = verified_corpus()
    values = observations(artifact, data)
    assert len(values) == 264
    assert sum(value is not None for _, _, value in values) == 146
    assert sum(value is None for _, _, value in values) == 118
    arrivals = data["arrivals"]
    assert type(arrivals["integer-arrival"]["expected"]["cast_arguments"]) is int
    assert type(arrivals["integral-float-arrival"]["expected"]["cast_arguments"]) is float
    assert str(arrivals["negative-zero-arrival"]["expected"]["cast_arguments"]) == "-0.0"
    assert list(arrivals["object-za-arrival"]["expected"]["cast_arguments"]) == ["z", "a"]
    assert len(data["verified_facts"]) == 31
    assert len(data["relations"]) * 2 == 52
    print(
        "recovery corpus: 31 verified arrivals; 264 API surfaces (146 valid/118 invalid); 2 raw JSON; 52 relations"
    )
