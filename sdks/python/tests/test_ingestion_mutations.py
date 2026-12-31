"""Source-isolated ingestion mutations using the actual hash and verifier backends."""

from __future__ import annotations

import functools
import hashlib
import importlib.util
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, Err, InvalidError, JNull, Ok
from bounded_authority_verifier import bounds as actual_bounds
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact_mutations import mutant_pair as artifact_mutant_pair
from test_ingestion_corpus import (
    arguments,
    bytes_chunks,
    observations,
    result,
    verified_reference,
    verify,
)

MUTATIONS = [
    [
        "domain",
        "framing",
        'INGESTION_PREFIX = b"BAP-ARTIFACT-PROOF\\x00INGESTION\\x00"',
        'INGESTION_PREFIX = b"BAP-ARTIFACT-PROOF\\x00INGESTION"',
    ],
    [
        "length_width",
        "framing",
        'return len(value).to_bytes(8, "big")',
        'return len(value).to_bytes(4, "big")',
    ],
    [
        "length_endian",
        "framing",
        'return len(value).to_bytes(8, "big")',
        'return len(value).to_bytes(8, "little")',
    ],
    [
        "integer_endian",
        "facade",
        'return value.to_bytes(8, "big", signed=True)',
        'return value.to_bytes(8, "little", signed=True)',
    ],
    [
        "integer_ascii",
        "facade",
        'return value.to_bytes(8, "big", signed=True)',
        'return str(value).encode("ascii")',
    ],
    [
        "integer_unsigned",
        "facade",
        'return value.to_bytes(8, "big", signed=True)',
        'return value.to_bytes(8, "big", signed=False)',
    ],
    [
        "integer_negative_guard",
        "facade",
        '    if not v2._is_int(value) or abs(value) > _unwrap(bounds_resolve(bounds, "integer_magnitude")):',
        '    if not v2._is_int(value) or value > _unwrap(bounds_resolve(bounds, "integer_magnitude")):',
    ],
    [
        "integer_positive_guard",
        "facade",
        '    if not v2._is_int(value) or abs(value) > _unwrap(bounds_resolve(bounds, "integer_magnitude")):',
        '    if not v2._is_int(value) or value < -_unwrap(bounds_resolve(bounds, "integer_magnitude")):',
    ],
    ["omit_fact_version", "facade", "        _ingestion_i64(facts.version, bounds),\n", ""],
    ["omit_fact_issuer", "facade", "        _unwrap(str_utf8(facts.issuer)),\n", ""],
    ["omit_fact_grant_id", "facade", "        _unwrap(str_utf8(facts.grant_id)),\n", ""],
    [
        "omit_fact_matched_audience",
        "facade",
        "        _unwrap(str_utf8(facts.matched_audience)),\n",
        "",
    ],
    ["omit_fact_issuer_key_fingerprint", "facade", "        facts.issuer_key_fingerprint,\n", ""],
    ["omit_fact_holder_thumbprint", "facade", "        facts.holder_thumbprint,\n", ""],
    ["omit_fact_issued_at", "facade", "        _ingestion_i64(facts.issued_at, bounds),\n", ""],
    ["omit_fact_not_before", "facade", "        _ingestion_i64(facts.not_before, bounds),\n", ""],
    ["omit_fact_expires_at", "facade", "        _ingestion_i64(facts.expires_at, bounds),\n", ""],
    ["omit_fact_proof_id", "facade", "        _unwrap(str_utf8(facts.proof_id)),\n", ""],
    ["omit_fact_invocation_id", "facade", "        _unwrap(str_utf8(facts.invocation_id)),\n", ""],
    ["omit_fact_operation", "facade", "        _unwrap(str_utf8(facts.operation)),\n", ""],
    [
        "omit_fact_proof_issued_at",
        "facade",
        "        _ingestion_i64(facts.proof_issued_at, bounds),\n",
        "",
    ],
    ["omit_fact_grant_hash", "facade", "        facts.grant_hash,\n", ""],
    ["omit_fact_request_hash", "facade", "        facts.request_hash,\n", ""],
    ["omit_fact_artifact_digest", "facade", "        facts.artifact_digest,\n", ""],
    [
        "omit_fact_artifact_format",
        "facade",
        "        _unwrap(str_utf8(facts.artifact_format)),\n",
        "",
    ],
    [
        "fact_order",
        "facade",
        "        _unwrap(str_utf8(facts.issuer)),\n        _unwrap(str_utf8(facts.grant_id)),",
        "        _unwrap(str_utf8(facts.grant_id)),\n        _unwrap(str_utf8(facts.issuer)),",
    ],
    [
        "omit_record_id",
        "facade",
        "            fact_values, (record_id, evaluation_time), retention_tag, retained_values",
        "            fact_values, (evaluation_time,), retention_tag, retained_values",
    ],
    [
        "omit_evaluation",
        "facade",
        "            fact_values, (record_id, evaluation_time), retention_tag, retained_values",
        "            fact_values, (record_id,), retention_tag, retained_values",
    ],
    [
        "omit_outer_facts_length",
        "framing",
        "        length_prefix(facts_bytes),\n",
        "",
    ],
    [
        "omit_outer_record_length",
        "framing",
        "        length_prefix(record_bytes),\n",
        "",
    ],
    [
        "bytes_tag_ascii",
        "facade",
        'return b"\\x00", (retention.digest,)',
        'return b"00", (retention.digest,)',
    ],
    [
        "pointer_tag_ascii",
        "facade",
        'return b"\\x01", (location, generation)',
        'return b"01", (location, generation)',
    ],
    [
        "omit_bytes_tag",
        "facade",
        'return b"\\x00", (retention.digest,)',
        'return b"", (retention.digest,)',
    ],
    [
        "omit_location",
        "facade",
        'return b"\\x01", (location, generation)',
        'return b"\\x01", (generation,)',
    ],
    [
        "omit_generation",
        "facade",
        'return b"\\x01", (location, generation)',
        'return b"\\x01", (location,)',
    ],
    [
        "retain_digest_validation",
        "facade",
        "        _require_artifact_digest(retention.digest)",
        "        pass",
    ],
    [
        "pointer_empty",
        "facade",
        "    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):",
        "    if len(raw) > _unwrap(bounds_resolve(bounds, limit)):",
    ],
    [
        "pointer_upper_bound",
        "facade",
        "    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):",
        "    if len(raw) < 1:",
    ],
    [
        "pointer_uri_restriction",
        "facade",
        "    raw = _unwrap(str_utf8(value))\n    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):",
        '    raw = _identifier_bytes(value, "retention", bounds)\n    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):',
    ],
    [
        "pointer_invalid_utf8",
        "facade",
        '    if type(value) is not str or not v2._is_well_formed(value):\n        _fail("artifact ingestion: pointer UTF-8")\n    raw = _unwrap(str_utf8(value))',
        '    raw = value.encode("utf-8", "surrogatepass")',
    ],
    [
        "shared_facts_validation",
        "facade",
        "        _validate_artifact_facts(facts, b)\n        _exact_record(record, IngestionRecord)",
        "        _exact_record(record, IngestionRecord)",
    ],
    [
        "record_shape",
        "inputs",
        "                if not init_names <= stored <= {f.name for f in fields(annotation)}:",
        "                if False:",
    ],
    [
        "inline_shape",
        "facade",
        "        _exact_record(retention, RetainedBytesDigest)",
        "        pass",
    ],
    [
        "pointer_shape",
        "facade",
        "        _exact_record(retention, RetainedPointer)",
        "        pass",
    ],
    [
        "record_identifier",
        "facade",
        '        record_id = _identifier_bytes(record.record_id, "record_id", b)',
        "        record_id = _unwrap(str_utf8(record.record_id))",
    ],
    [
        "retained_digest_type",
        "facade",
        '        if type(retention.digest) is not bytes:\n            _fail("artifact ingestion: retained digest type")',
        "        pass",
    ],
    [
        "pointer_trim",
        "facade",
        "    raw = _unwrap(str_utf8(value))\n    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):",
        "    raw = _unwrap(str_utf8(value.strip()))\n    if not 1 <= len(raw) <= _unwrap(bounds_resolve(bounds, limit)):",
    ],
    [
        "shared_record_subtype",
        "facade",
        '    if type(value) is not expected:\n        _fail("artifact value: exact record type")',
        '    if not isinstance(value, expected):\n        _fail("artifact value: exact record type")',
    ],
    [
        "retained_bytes_subtype",
        "facade",
        "    if type(retention) is RetainedBytesDigest:\n        _exact_record(retention, RetainedBytesDigest)",
        "    if isinstance(retention, RetainedBytesDigest):",
    ],
    [
        "retained_pointer_subtype",
        "facade",
        "    if type(retention) is RetainedPointer:\n        _exact_record(retention, RetainedPointer)",
        "    if isinstance(retention, RetainedPointer):",
    ],
    [
        "request_jcs_bounds_bleed",
        "facade",
        "        _validate_artifact_facts(facts, b)\n        _exact_record(record, IngestionRecord)",
        "        _validate_artifact_facts(facts, b)\n        _unwrap(_request_digest(facts.operation, JNull(), b))\n        _exact_record(record, IngestionRecord)",
    ],
    [
        "rf8_excluded_integer_bounds_leak",
        "facade",
        "    _exact_record(facts, ArtifactFacts)\n    if (\n        not v2._is_int(facts.version)",
        '    _exact_record(facts, ArtifactFacts)\n    for value in (facts.version, facts.issued_at, facts.not_before, facts.expires_at, facts.proof_issued_at):\n        if not v2._is_int(value) or abs(value) > _unwrap(bounds_resolve(bounds, "integer_magnitude")):\n            _fail("incorrect recovery magnitude check")\n    if (\n        not v2._is_int(facts.version)',
    ],
]


def native_observations(module: Any, data: dict[str, Any]) -> tuple[tuple[str, str, Any], ...]:
    # Complements JSON-expressible cases with real native subtype/bytes inputs.
    facts, record, _ = arguments(module, data, data["cases"]["arrival-base-bytes"])
    rows = []
    low_json = Bounds(
        {
            "json_bytes": 1,
            "jcs_bytes": 1,
            "string_bytes": 1,
            "key_bytes": 1,
            "total_nodes": 1,
            "depth": 1,
        }
    )

    def observe(name: str, value: Any) -> None:
        if isinstance(value, Ok):
            rows.append((name, "ok", value.value))
        else:
            assert (
                isinstance(value, Err)
                and str(value.error) == "invalid"
                and not hasattr(value, "value")
            )
            rows.append((name, "invalid", None))

    observe("no_jcs_bounds_bleed", module.ingestion_reference_digest(facts, record, low_json))
    spaced = module.IngestionRecord(
        record.record_id, record.evaluation_time, module.RetainedPointer(" key ", " generation ")
    )
    observe("opaque_pointer_spacing", module.ingestion_reference_digest(facts, spaced))

    class RecordSubtype(module.IngestionRecord):
        pass

    class FactsSubtype(type(facts)):
        pass

    class BytesSubtype(module.RetainedBytesDigest):
        pass

    class PointerSubtype(module.RetainedPointer):
        pass

    observe(
        "record_subtype", module.ingestion_reference_digest(facts, RecordSubtype(**record.__dict__))
    )
    malformed_facts = object.__new__(FactsSubtype)
    for field in type(facts).__slots__:
        object.__setattr__(malformed_facts, field, getattr(facts, field))
    observe("facts_subtype", module.ingestion_reference_digest(malformed_facts, record))

    def observe_native(name: str, callback: Any) -> None:
        try:
            value = callback()
        except InvalidError:
            rows.append((name, "invalid", None))
        else:
            rows.append((name, "accepted", value))

    # The public normalizer also protects these helpers. Exercise each helper's own
    # contract on actual native values so its source mutation remains observable.
    observe_native(
        "helper_record_control", lambda: module._exact_record(record, module.IngestionRecord)
    )
    observe_native(
        "helper_pointer_control",
        lambda: module._ingestion_pointer_text("x", "retention_location_bytes", Bounds()),
    )
    observe_native(
        "helper_bytes_control",
        lambda: module._ingestion_retention_values(
            module.RetainedBytesDigest(facts.artifact_digest), Bounds()
        ),
    )
    observe_native(
        "helper_pointer_utf8",
        lambda: module._ingestion_pointer_text("\ud800", "retention_location_bytes", Bounds()),
    )
    observe_native(
        "helper_record_subtype",
        lambda: module._exact_record(RecordSubtype(**record.__dict__), module.IngestionRecord),
    )
    for label, retained in (
        ("helper_bytes_subtype", BytesSubtype(facts.artifact_digest)),
        ("helper_pointer_subtype", PointerSubtype("x", "g")),
    ):
        observe_native(
            label, lambda retained=retained: module._ingestion_retention_values(retained, Bounds())
        )
    for label, retained in (
        ("helper_bytes_extra", module.RetainedBytesDigest(facts.artifact_digest)),
        ("helper_pointer_extra", module.RetainedPointer("x", "g")),
    ):
        object.__setattr__(retained, "unexpected", "extra")
        observe_native(
            label, lambda retained=retained: module._ingestion_retention_values(retained, Bounds())
        )
    for name, retained in (
        ("bytes_subtype", BytesSubtype(facts.artifact_digest)),
        ("pointer_subtype", PointerSubtype("x", "g")),
    ):
        observe(
            name,
            module.ingestion_reference_digest(
                facts, module.IngestionRecord(record.record_id, record.evaluation_time, retained)
            ),
        )
    for label, native in (
        ("str32", "x" * 32),
        ("list32", [1] * 32),
        ("bytearray32", bytearray([1] * 32)),
        ("none", None),
    ):
        try:
            module._ingestion_retention_values(module.RetainedBytesDigest(native), Bounds())
        except InvalidError:
            outcome = "InvalidError"
        except TypeError:
            outcome = "TypeError"
        else:
            outcome = "accepted"
        rows.append(("retained_native_" + label, outcome, None))

    # Existing RF8 behavior must remain equal under tightened bounds; no new fixture is invented.
    null_facts = verify(data, "null-arrival")
    context = module.RecoveryContext("urn:scope", "urn:caller", JNull())
    members = module.RecoveryMembers(
        context.authority_scope,
        context.caller_identity,
        null_facts.invocation_id,
        null_facts.grant_hash,
        null_facts.artifact_digest,
        null_facts.artifact_format,
        null_facts.operation,
        JNull(),
    )
    for label, bounds in (("default", Bounds()), ("tight", Bounds({"integer_magnitude": 1}))):
        observe(
            "rf8_facts_" + label, module.recovery_fingerprint_for_facts(null_facts, context, bounds)
        )
        observe("rf8_members_" + label, module.recovery_fingerprint(members, bounds))
    return tuple(rows)


@functools.lru_cache(maxsize=1)
def baseline() -> tuple[tuple[str, str, Any], ...]:
    data = verified_reference()
    actual = observations(artifact, data)
    expected = tuple(
        (case["id"], "ok", bytes.fromhex(case["expected"]["material"]["digest_hex"]))
        if case["expected"]["verdict"] == "valid"
        else (case["id"], "invalid", None)
        for case in data["cases"].values()
        if "surface" not in case
    )
    assert actual == expected  # Independent promoted known answers precede mutation claims.
    guards = native_observations(artifact, data)
    by_name = {name: (status, value) for name, status, value in guards}
    known = data["cases"]["arrival-base-bytes"]["expected"]["material"]
    assert by_name["no_jcs_bounds_bleed"] == ("ok", bytes.fromhex(known["digest_hex"]))
    facts_blob = bytes_chunks(known["facts_bytes_hex_chunks"])
    record_blob = bytes_chunks(known["record_bytes_hex_chunks"])
    pointer_preimage = (
        b"BAP-ARTIFACT-PROOF\x00INGESTION\x00"
        + len(facts_blob).to_bytes(8, "big")
        + facts_blob
        + len(record_blob).to_bytes(8, "big")
        + record_blob
        + b"\x01"
        + len(b" key ").to_bytes(8, "big")
        + b" key "
        + len(b" generation ").to_bytes(8, "big")
        + b" generation "
    )
    assert by_name["opaque_pointer_spacing"] == ("ok", hashlib.sha256(pointer_preimage).digest())
    assert by_name["helper_record_control"] == ("accepted", None)
    assert by_name["helper_pointer_control"] == ("accepted", b"x")
    facts, _, _ = arguments(artifact, data, data["cases"]["arrival-base-bytes"])
    assert by_name["helper_bytes_control"] == ("accepted", (b"\x00", (facts.artifact_digest,)))
    for name in ("record_subtype", "facts_subtype", "bytes_subtype", "pointer_subtype"):
        assert by_name[name] == ("invalid", None)
    for name in (
        "helper_pointer_utf8",
        "helper_record_subtype",
        "helper_bytes_subtype",
        "helper_pointer_subtype",
        "helper_bytes_extra",
        "helper_pointer_extra",
    ):
        assert by_name[name] == ("invalid", None)
    for name in ("str32", "list32", "bytearray32", "none"):
        assert by_name["retained_native_" + name] == ("InvalidError", None)
    rf8 = [
        by_name["rf8_" + kind + "_" + label]
        for kind in ("facts", "members")
        for label in ("default", "tight")
    ]
    assert all(value == rf8[0] and value[0] == "ok" for value in rf8)
    return actual + guards


def test_unchanged_ingestion_clone_uses_the_actual_framing_owner() -> None:
    needle = 'INGESTION_PREFIX = b"BAP-ARTIFACT-PROOF\\x00INGESTION\\x00"'
    _, module = artifact_mutant_pair("ingestion_control", "framing", needle, needle)
    assert module._hash_ingestion.__module__ != artifact._hash_ingestion.__module__
    data = verified_reference()
    assert observations(module, data) + native_observations(module, data) == baseline()


@pytest.mark.parametrize(
    ("name", "owner", "needle", "replacement"), MUTATIONS, ids=[row[0] for row in MUTATIONS]
)
def test_ingestion_source_mutation_is_killed(
    name: str, owner: str, needle: str, replacement: str
) -> None:
    scope = (
        "_ingestion_fact_values" if name.startswith("omit_fact_") or name == "fact_order" else None
    )
    _, module = artifact_mutant_pair("ingestion_" + name, owner, needle, replacement, scope=scope)
    data = verified_reference()
    expected = baseline()
    actual = observations(module, data) + native_observations(module, data)
    changed = [before[0] for before, after in zip(expected, actual, strict=True) if before != after]
    assert changed, name
    if name.startswith("omit_fact_"):
        field = name.removeprefix("omit_fact_")
        control = next(value for value in data["controls"] if value["field"] == field)
        case = data["cases"][control["case_id"]]
        assert control["facts_provenance"] == "constructed_value_contract"
        computed = result(module, data, case)
        assert isinstance(computed, Ok)
        assert computed.value.hex() == control["mutated_digest_hex"]
        assert (
            computed.value
            == hashlib.sha256(bytes_chunks(control["mutated_preimage_hex_chunks"])).digest()
        )
    print(f"ingestion mutation {name}: counterexample={changed[0]}")


def bounds_observation(name: str, replacement: str | None) -> tuple[bool, bool, bool, bool]:
    source = Path(str(actual_bounds.__file__)).read_text()
    needle = '    "retention_location_bytes": 8192,'
    assert source.count(needle) == 1
    if replacement is not None:
        source = source.replace(needle, replacement, 1)
    module_name = f"bounded_authority_verifier._ingestion_bounds_{name}"
    module = types.ModuleType(module_name)
    module.__package__ = "bounded_authority_verifier"
    module.__file__ = str(actual_bounds.__file__)
    module.__spec__ = importlib.util.spec_from_loader(module_name, loader=None)
    sys.modules[module_name] = module
    try:
        exec(compile(source, f"<ingestion-bounds:{name}>", "exec"), module.__dict__)
        values = []
        for limit in (0, 1, 8192, 8193):
            try:
                _unwrap(module.bounds_new({"retention_location_bytes": limit}))
            except InvalidError:
                values.append(False)
            else:
                values.append(True)
        return tuple(values)
    finally:
        sys.modules.pop(module_name, None)


def test_retention_location_maximum_mutation_has_a_real_constructor_control() -> None:
    assert bounds_observation("control", None) == (False, True, True, False)
    assert bounds_observation("widened", '    "retention_location_bytes": 8193,') != (
        False,
        True,
        True,
        False,
    )


def test_encoded_integer_helper_rejects_both_signs_on_actual_native_values() -> None:
    # This companion targets primitive refusal families if a public coherence check also refuses.
    from bounded_authority_verifier import bounds_new

    for value in (-8, 8):
        with pytest.raises(InvalidError):
            artifact._ingestion_i64(value, _unwrap(bounds_new({"integer_magnitude": 7})))
