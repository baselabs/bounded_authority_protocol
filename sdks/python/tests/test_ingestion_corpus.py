"""Pinned independent ingestion vectors over actual artifact verification."""

from __future__ import annotations

import copy
import functools
import hashlib
import json
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, Err, InvalidError, Ok, json_decode, v2
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.facts import ArtifactFacts
from test_recovery_corpus import (
    DIGESTS,
    FACT_NAMES,
    INDEX_SHA256,
    ROOT,
    record,
    tagged,
    un64,
    verified_corpus,
)


def decoded(raw: bytes) -> Any:
    _unwrap(json_decode(raw))  # Actual default metadata ceilings before native recipes.
    return json.loads(raw)


def bytes_chunks(values: list[str]) -> bytes:
    return bytes.fromhex("".join(values))


@functools.lru_cache(maxsize=1)
def snapshot() -> dict[str, Any]:
    # Deliberately reads the shared product snapshot after root promotes it.
    raw = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == INDEX_SHA256
    index = decoded(raw)
    assert index["profile"] == "bap-detached-artifact-digests"
    assert index["private_material_tracked"] is False
    arrivals, cases, controls, relations = {}, {}, [], []
    seen = set()
    for entry in index["files"]:
        assert set(entry) == {"path", "bytes", "sha256"}
        name = entry["path"]
        assert (
            type(name) is str
            and "/" not in name
            and name not in {"", ".", ".."}
            and name not in seen
        )
        seen.add(name)
        raw = (ROOT / name).read_bytes()
        assert (
            len(raw) == entry["bytes"] <= 65536
            and hashlib.sha256(raw).hexdigest() == entry["sha256"]
        )
        values = decoded(raw)
        assert type(values) is list
        if name.startswith("arrivals-"):
            for value in values:
                assert value["id"] not in arrivals
                arrivals[value["id"]] = value
        elif name.startswith("ingestion-cases-"):
            for value in values:
                assert value["id"] not in cases
                assert value.get("surface") != "framing", (
                    "Unmaterialized history is not an executed API case."
                )
                cases[value["id"]] = value
        elif name.startswith("encoder-controls-"):
            controls.extend(values)
        elif name == "ingestion-relations.json":
            relations = values
        else:
            assert name.startswith("recovery-cases-") or name == "relations.json"
    # Official promoted snapshot cardinalities, independent of SDK output.
    assert len(seen) == 29
    assert len(arrivals) == 31
    assert len(cases) == 278 and len(controls) == 17 and len(relations) == 37
    assert sum(c.get("surface") == "json_boundary_before_ingestion" for c in cases.values()) == 2
    return {
        "index": index,
        "arrivals": arrivals,
        "cases": cases,
        "controls": controls,
        "relations": relations,
        "verified": {},
        "results": {},
    }


def verify(
    data: dict[str, Any], arrival_id: str, overrides: dict[str, Any] | None = None
) -> ArtifactFacts:
    changes = overrides or {}
    key = (arrival_id, json.dumps(changes, sort_keys=True))
    if key not in data["verified"]:
        arrival = data["arrivals"][arrival_id]
        values = {**arrival["expected"], **changes}
        expected = artifact.ExpectedArtifact(
            trusted_issuer=v2.TrustedIssuer(
                values["trusted_issuer"]["key_id"], un64(values["trusted_issuer"]["public_key"])
            ),
            issuer=values["issuer"],
            audience=values["audience"],
            invocation_id=values["invocation_id"],
            operation=values["operation"],
            cast_arguments=tagged(values["cast_arguments"]),
            artifact_digest=un64(values["artifact_digest"]),
            artifact_format=values["artifact_format"],
            evaluation_time=values["evaluation_time"],
            clock_skew=values["clock_skew"],
            proof_max_age=values["proof_max_age"],
            nonce=v2.NonceNotRequired()
            if values["nonce"] is None
            else v2.NonceRequired(values["nonce"]),
        )
        hashed = artifact.artifact_digest(un64(arrival["artifact_base64url"]))
        assert isinstance(hashed, Ok) and hashed.value == expected.artifact_digest
        result = artifact.check_envelope(
            arrival["grant_compact"].encode(), arrival["proof_compact"].encode(), expected
        )
        assert isinstance(result, Ok), arrival_id
        assert set(arrival["facts"]) == set(FACT_NAMES)
        for field in FACT_NAMES:
            value = arrival["facts"][field]
            assert getattr(result.value, field) == (un64(value) if field in DIGESTS else value), (
                arrival_id,
                field,
            )
        data["verified"][key] = result.value
    return data["verified"][key]


@functools.lru_cache(maxsize=1)
def verified_reference() -> dict[str, Any]:
    data = snapshot()
    shared = verified_corpus()
    assert data["arrivals"] == shared["arrivals"]
    # Reuse the existing real verification once per run, never recorded facts as a substitute.
    for arrival_id, facts in shared["verified_facts"].items():
        data["verified"][(arrival_id, "{}")] = facts
    assert len(data["verified"]) == 31
    return data


def restored(case: dict[str, Any]) -> dict[str, Any]:
    values = copy.deepcopy(case["input"])
    for recipe in case.get("runtime_recipes", []):
        kind = recipe["kind"]
        if kind == "integer_decimal":
            native = int(recipe["value"])
        elif kind == "float_lexeme":
            native = float(recipe["value"])
        elif kind == "text_repeat":
            native = recipe["unit"] * recipe["count"]  # Real finite text, never a fake length.
        elif kind == "invalid_utf8_text":
            native = bytes_chunks(recipe["hex_chunks"]).decode("utf-8", "surrogatepass")
        elif kind == "utf8_text_chunks":
            native = bytes_chunks(recipe["hex_chunks"]).decode("utf-8")
        else:
            assert kind == "raw_bytes"
            native = un64(recipe["base64url"])
        target = values
        for component in recipe["path"][:-1]:
            target = target[component]
        target[recipe["path"][-1]] = native
    return values


def arguments(module: Any, data: dict[str, Any], case: dict[str, Any]) -> tuple[Any, Any, Bounds]:
    values = restored(case)
    provenance = case["facts_provenance"]
    input_facts = values["facts"]
    if provenance["kind"] == "verified_arrival":
        facts = verify(data, provenance["arrival_id"], provenance.get("expected_overrides"))
        assert type(input_facts) is dict
        for field in FACT_NAMES:
            value = input_facts[field]
            assert getattr(facts, field) == (un64(value) if field in DIGESTS else value)
    else:
        assert provenance["kind"] == "constructed_value_contract"
        # These are expressly constructed input values. Never call them verified facts.
        verify(data, provenance["base_arrival_id"])
        if type(input_facts) is dict:
            facts = record(
                ArtifactFacts,
                {
                    name: un64(value) if name in DIGESTS and type(value) is str else value
                    for name, value in input_facts.items()
                },
            )
        else:
            facts = input_facts
    input_record = values["record"]
    if type(input_record) is dict:
        input_record = copy.deepcopy(input_record)
        retention = input_record.get("retention")
        if type(retention) is dict and retention.get("tag") == "bytes_digest":
            input_record["retention"] = record(
                module.RetainedBytesDigest,
                {
                    name: un64(value) if name == "digest" and type(value) is str else value
                    for name, value in retention.items()
                    if name != "tag"
                },
            )
        elif type(retention) is dict and retention.get("tag") == "immutable_pointer":
            input_record["retention"] = record(
                module.RetainedPointer,
                {name: value for name, value in retention.items() if name != "tag"},
            )
        input_record = record(module.IngestionRecord, input_record)
    return facts, input_record, Bounds(values["bounds"])


def result(module: Any, data: dict[str, Any], case: dict[str, Any]) -> Any:
    key = (module.__name__, case["id"])
    if key not in data["results"]:
        facts, input_record, bounds = arguments(module, data, case)
        data["results"][key] = module.ingestion_reference_digest(facts, input_record, bounds)
    return data["results"][key]


def assert_known_material(data: dict[str, Any], case: dict[str, Any]) -> None:
    material = case["expected"]["material"]
    computed = result(artifact, data, case)
    assert isinstance(computed, Ok), case["id"]
    preimage = bytes_chunks(material["preimage_hex_chunks"])
    assert (
        computed.value == hashlib.sha256(preimage).digest() == bytes.fromhex(material["digest_hex"])
    )
    assert (
        computed.value == un64(material["digest_base64url"])
        and list(computed.value) == material["digest_raw"]
    )
    facts, input_record, bounds = arguments(artifact, data, case)
    actual_fields = artifact._ingestion_fact_values(facts, bounds)
    assert len(actual_fields) == len(material["fact_fields"]) == 17
    for value, field in zip(actual_fields, material["fact_fields"], strict=True):
        assert value == bytes_chunks(field["bytes_hex_chunks"])
        assert len(value).to_bytes(8, "big").hex() == field["length_prefix_hex"]
    assert material["record_fields"][0]["name"] == "record_id"
    assert (
        bytes_chunks(material["record_fields"][0]["bytes_hex_chunks"])
        == input_record.record_id.encode()
    )
    assert bytes_chunks(
        material["record_fields"][1]["bytes_hex_chunks"]
    ) == input_record.evaluation_time.to_bytes(8, "big", signed=True)
    actual_facts = b"".join(len(value).to_bytes(8, "big") + value for value in actual_fields)
    actual_record = (
        len(input_record.record_id.encode()).to_bytes(8, "big")
        + input_record.record_id.encode()
        + (8).to_bytes(8, "big")
        + input_record.evaluation_time.to_bytes(8, "big", signed=True)
    )
    tag, retained_values = artifact._ingestion_retention_values(input_record.retention, bounds)
    assert tag.hex() == material["retention"]["tag_hex"]
    assert (
        tuple(bytes_chunks(item["bytes_hex_chunks"]) for item in material["retention"]["fields"])
        == retained_values
    )
    actual_retention = tag + b"".join(
        len(value).to_bytes(8, "big") + value for value in retained_values
    )
    assert actual_facts == bytes_chunks(material["facts_bytes_hex_chunks"])
    assert actual_record == bytes_chunks(material["record_bytes_hex_chunks"])
    expected_preimage = (
        b"BAP-ARTIFACT-PROOF\x00INGESTION\x00"
        + len(actual_facts).to_bytes(8, "big")
        + actual_facts
        + len(actual_record).to_bytes(8, "big")
        + actual_record
        + actual_retention
    )
    assert expected_preimage == preimage


@pytest.mark.parametrize("case_id", tuple(snapshot()["cases"]))
def test_ingestion_reference_case(case_id: str) -> None:
    data = verified_reference()
    case = data["cases"][case_id]
    if case.get("surface") == "json_boundary_before_ingestion":
        with pytest.raises(InvalidError):
            _unwrap(json_decode(un64(case["raw_json_base64url"])))
    elif case["expected"]["verdict"] == "valid":
        assert_known_material(data, case)
    else:
        assert case["expected"]["verdict"] == "invalid"
        computed = result(artifact, data, case)
        closed = (
            isinstance(computed, Err)
            and str(computed.error) == "invalid"
            and not hasattr(computed, "value")
        )
        assert closed


@pytest.mark.parametrize("relation", snapshot()["relations"])
def test_ingestion_actual_output_relationship(relation: dict[str, str]) -> None:
    data = verified_reference()
    left = result(artifact, data, data["cases"][relation["left"]])
    right = result(artifact, data, data["cases"][relation["right"]])
    assert isinstance(left, Ok) and isinstance(right, Ok)
    assert (left.value == right.value) == (relation["relation"] == "equal")


def observations(module: Any, data: dict[str, Any]) -> tuple[tuple[str, str, Any], ...]:
    values = []
    for case in data["cases"].values():
        if "surface" in case:
            continue
        facts, input_record, bounds = arguments(module, data, case)
        # Harness construction is outside this try; only actual mutated API behavior is observed.
        try:
            actual = module.ingestion_reference_digest(facts, input_record, bounds)
        except (InvalidError, TypeError, ValueError, OverflowError) as error:
            values.append((case["id"], "raised", type(error).__name__))
        else:
            if isinstance(actual, Ok):
                values.append((case["id"], "ok", actual.value))
            else:
                assert (
                    isinstance(actual, Err)
                    and str(actual.error) == "invalid"
                    and not hasattr(actual, "value")
                )
                values.append((case["id"], "invalid", None))
    return tuple(values)


def test_ingestion_reference_counts_and_maximum_dimensions() -> None:
    data = verified_reference()
    actual = observations(artifact, data)
    assert len(actual) == 276
    assert sum(status == "ok" for _, status, _ in actual) == 108
    assert sum(status == "invalid" for _, status, _ in actual) == 168
    assert len(data["verified"]) == 32  # Includes the actual negative evaluation context.
    assert len(data["controls"]) == 17 and len(data["relations"]) == 37
    for alternative, size in (("pointer", 11978), ("inline", 3298)):
        case = data["cases"]["maximum-closed-dimensions-" + alternative]
        assert case["facts_provenance"]["kind"] == "constructed_value_contract"
        assert_known_material(data, case)
        material = case["expected"]["material"]
        assert len(bytes_chunks(material["preimage_hex_chunks"])) == size
        assert len(bytes_chunks(material["facts_bytes_hex_chunks"])) == 2676
        assert len(bytes_chunks(material["record_bytes_hex_chunks"])) == 536
    assert not any(c.get("surface") == "framing" for c in data["cases"].values())
    # The separate candidate history remains unresolved/not_executed in preparation records.
    # No skip or pass is substituted for it in the API/JSON counts above.
