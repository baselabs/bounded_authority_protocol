"""Closed native values and inverse grammars at the public profile boundaries."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from bounded_authority_verifier import (
    Err,
    JArray,
    JInt,
    JNull,
    JObject,
    JString,
    Ok,
    SigningInput,
    base64url_decode,
    base64url_encode,
    jcs_encode,
    typed_project,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier import query_projection as query
from bounded_authority_verifier import tool_call_artifact as tool
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import INVOCATION, resign, unwrap
from test_ingestion_reference import actual_arrival, inline
from test_query_projection import model, projected
from test_recovery_fingerprint import context, members, replace_artifact_facts
from test_tool_call_artifact import context as tool_context
from test_tool_call_artifact import frame, raw


class DerivedText(str):
    """An actual native string subclass, outside the closed pointer field type."""


@pytest.mark.parametrize("field", ("location", "generation"))
def test_ingestion_pointer_requires_exact_native_strings(field: str) -> None:
    arrival = actual_arrival()
    pointer = artifact.RetainedPointer("store:object", "generation")
    record = replace(inline(arrival), retention=pointer)
    assert isinstance(artifact.ingestion_reference_digest(arrival.facts, record), Ok)
    changed = replace(pointer, **{field: DerivedText(getattr(pointer, field))})
    assert isinstance(
        artifact.ingestion_reference_digest(arrival.facts, replace(record, retention=changed)), Err
    )


@pytest.mark.parametrize(
    "key",
    (
        "io.MCP/trace",
        "IO.mcp/trace",
        "io.ModelContextProtocol/trace",
        "IO.MODELCONTEXTPROTOCOL/trace",
        "IO.bounded-authority/trace",
        "io.BOUNDED-AUTHORITY/trace",
        "example.MCP/trace",
        "io.MCP.extra/trace",
    ),
)
def test_transit_reserved_prefixes_are_case_insensitive(key: str) -> None:
    request = frame(actual_arrival())
    good = "Example.Trace/span"
    request["params"]["_meta"][good] = "trace"
    assert isinstance(
        tool.prepare_tool_call(raw(request), tool_context(transit_metadata_keys=(good,))), Ok
    )
    del request["params"]["_meta"][good]
    request["params"]["_meta"][key] = "trace"
    assert isinstance(
        tool.prepare_tool_call(raw(request), tool_context(transit_metadata_keys=(key,))), Err
    )


@pytest.mark.parametrize("field", ("resource", "field"))
def test_query_names_are_nonempty_on_all_three_surfaces(field: str) -> None:
    assert isinstance(query.project_query(model(resource=" ", field="café")), Ok)
    output = projected()
    output = JObject({**output.v, field: JString(b"")})
    encoded = _unwrap(jcs_encode(_unwrap(typed_project(output))))
    results = (
        query.project_query(model(**{field: ""})),
        query.query_artifact(output),
        query.decode_query_artifact(encoded),
    )
    assert tuple(isinstance(result, Err) for result in results) == (True, True, True)


@pytest.mark.parametrize("mixed", (False, True), ids=("null-only", "mixed-null"))
def test_query_membership_uses_only_the_explicit_null_predicate(mixed: bool) -> None:
    assert isinstance(query.project_query(model(filter=("is_null", ("state",)))), Ok)
    assert isinstance(query.project_query(model(filter=("in", ("state",), (("integer", 1),)))), Ok)
    sources = (("integer", 1), ("null",)) if mixed else (("null",),)
    values = (JInt(1), JNull()) if mixed else (JNull(),)
    output = projected()
    output = JObject(
        {
            **output.v,
            "filter": JArray((JString(b"in"), JArray((JString(b"state"),)), JArray(values))),
        }
    )
    encoded = _unwrap(jcs_encode(_unwrap(typed_project(output))))
    results = (
        query.project_query(model(filter=("in", ("state",), sources))),
        query.query_artifact(output),
        query.decode_query_artifact(encoded),
    )
    assert tuple(isinstance(result, Err) for result in results) == (True, True, True)


def test_combined_zero_expected_and_signed_proof_digest_is_refused() -> None:
    arrival = actual_arrival()
    assert isinstance(artifact.check_envelope(arrival.grant, arrival.wire, arrival.expected), Ok)
    claims = json.loads(_unwrap(base64url_decode(arrival.wire.split(b".")[1])))
    claims["ba_art"] = _unwrap(base64url_encode(bytes(32))).decode()
    changed = resign(arrival.wire, arrival.holder_key, claims=claims)
    expected = replace(arrival.expected, artifact_digest=bytes(32))
    assert isinstance(artifact.decode_proof(changed), Err)
    assert isinstance(artifact.check_envelope(arrival.grant, changed, expected), Err)


@pytest.mark.parametrize("spaced", (False, True), ids=("reordered", "whitespace"))
def test_artifact_assembly_preserves_accepted_raw_signing_segments(spaced: bool) -> None:
    arrival = actual_arrival()
    canonical = unwrap(artifact.proof_signing_input(arrival.proof))
    segments = []
    for encoded in (canonical.protected_segment, canonical.payload_segment):
        value = json.loads(_unwrap(base64url_decode(encoded)))
        changed = value if spaced else dict(reversed(tuple(value.items())))
        raw_json = json.dumps(
            changed, indent=2 if spaced else None, separators=None if spaced else (",", ":")
        ).encode()
        segments.append(_unwrap(base64url_encode(raw_json)))
    signing = SigningInput("detached_artifact_proof", segments[0], segments[1])
    message = segments[0] + b"." + segments[1]
    signature = arrival.holder_key.sign(message)
    compact = unwrap(artifact.assemble_compact(signing, signature))
    assert compact == message + b"." + _unwrap(base64url_encode(signature))
    assert compact != arrival.wire
    assert isinstance(artifact.check_envelope(arrival.grant, compact, arrival.expected), Ok)
    order = 2**252 + 27742317777372353535851937790883648493
    for malformed in (signature[:32] + order.to_bytes(32, "little"), bytes(32) + signature[32:]):
        assert isinstance(artifact.assemble_compact(signing, malformed), Err)


@pytest.mark.parametrize(
    "index,value",
    ((14, "0"), (14, "6"), (19, "0"), (19, "c")),
    ids=("version-0", "version-6", "variant-0", "variant-c"),
)
def test_recovery_uuid_version_and_variant_rules_already_hold(index: int, value: str) -> None:
    arrival = actual_arrival()
    service = members(arrival)
    host = context(arrival)
    assert unwrap(artifact.recovery_fingerprint(service)) == unwrap(
        artifact.recovery_fingerprint_for_facts(arrival.facts, host)
    )
    invocation = INVOCATION[:index] + value + INVOCATION[index + 1 :]
    # These changed facts are native value-contract inputs, not verified provenance.
    facts = replace_artifact_facts(arrival.facts, invocation_id=invocation)
    assert isinstance(
        artifact.recovery_fingerprint(replace(service, invocation_id=invocation)), Err
    )
    assert isinstance(artifact.recovery_fingerprint_for_facts(facts, host), Err)
