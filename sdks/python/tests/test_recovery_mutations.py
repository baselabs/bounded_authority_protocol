"""Recovery source mutations over real API calls and pinned independent byte vectors."""

from __future__ import annotations

import functools
import hashlib
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, InvalidError
from bounded_authority_verifier import detached_artifact as artifact
from test_detached_artifact import unwrap
from test_detached_artifact_mutations import mutant_pair
from test_recovery_corpus import observations, verified_corpus
from test_recovery_fingerprint import replace_artifact_facts


def guard_observations(module: Any, data: dict[str, Any]) -> tuple[tuple[str, str, Any], ...]:
    facts = data["verified_facts"]["base"]
    values = []
    for label, value in (
        ("control", facts),
        ("grant_hash", replace_artifact_facts(facts, grant_hash=bytes(32))),
        ("artifact_digest", replace_artifact_facts(facts, artifact_digest=bytes(32))),
    ):
        try:
            module._validate_artifact_facts(value, Bounds({"integer_magnitude": 1}))
        except InvalidError:
            values.append(("shared_validator", label, False))
        else:
            values.append(("shared_validator", label, True))
    data_bytes = b"actual recovery mutation domain control"
    values.append(("artifact_domain", "digest", unwrap(module.artifact_digest(data_bytes))))
    return tuple(values)


@functools.lru_cache(maxsize=1)
def baseline() -> tuple[tuple[str, str, Any], ...]:
    data = verified_corpus()
    actual = observations(artifact, data)
    expected = []
    for case in data["cases"].values():
        if case["surface"] != "both":
            continue
        for surface in ("members", "facts"):
            outcome = case["expected"][surface]
            if type(outcome) is str:
                value = bytes.fromhex(case["expected"]["fingerprint_hex"])
            elif outcome["verdict"] == "valid":
                value = bytes.fromhex(outcome["material"]["fingerprint_hex"])
            else:
                value = None
            expected.append((case["id"], surface, value))
    assert actual == tuple(expected)  # The prerequisite is independent bytes, not a round-trip.
    guards = guard_observations(artifact, data)
    assert [value for _, _, value in guards[:3]] == [True, False, False]
    assert (
        guards[-1][2]
        == hashlib.sha256(
            b"BAP-ARTIFACT-PROOF\x00ARTIFACT\x00" + b"actual recovery mutation domain control"
        ).digest()
    )
    return actual + guards


MUTATIONS = [
    (
        "artifact_domain",
        "framing",
        'ARTIFACT_PREFIX = b"BAP-ARTIFACT-PROOF\\x00ARTIFACT\\x00"',
        'ARTIFACT_PREFIX = b"BAP-ARTIFACT-PROOF\\x00ARTIFACT"',
    ),
    (
        "recovery_domain",
        "framing",
        'RECOVERY_PREFIX = b"BAP-ARTIFACT-PROOF\\x00RECOVERY\\x00"',
        'RECOVERY_PREFIX = b"BAP-ARTIFACT-PROOF\\x00RECOVERY"',
    ),
    (
        "recovery_length_width",
        "framing",
        'return len(value).to_bytes(8, "big")',
        'return len(value).to_bytes(4, "big")',
    ),
    (
        "recovery_length_endianness",
        "framing",
        'return len(value).to_bytes(8, "big")',
        'return len(value).to_bytes(8, "little")',
    ),
    ("recovery_length_omission", "framing", "        digest.update(length)", "        pass"),
    (
        "recovery_member_order",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (caller, scope, invocation, members.grant_hash, members.artifact_digest,\n"
        "            format_bytes, canonical_request)",
    ),
    (
        "recovery_omit_scope",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (caller, invocation, members.grant_hash, members.artifact_digest, format_bytes, "
        "canonical_request)",
    ),
    (
        "recovery_omit_caller",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (scope, invocation, members.grant_hash, members.artifact_digest, format_bytes, "
        "canonical_request)",
    ),
    (
        "recovery_omit_invocation",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (scope, caller, members.grant_hash, members.artifact_digest, format_bytes, "
        "canonical_request)",
    ),
    (
        "recovery_omit_grant_hash",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (scope, caller, invocation, members.artifact_digest, format_bytes, "
        "canonical_request)",
    ),
    (
        "recovery_omit_artifact_digest",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (scope, caller, invocation, members.grant_hash, format_bytes, canonical_request)",
    ),
    (
        "recovery_omit_artifact_format",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (scope, caller, invocation, members.grant_hash, members.artifact_digest, "
        "canonical_request)",
    ),
    (
        "recovery_omit_request_material",
        "facade",
        "    return (\n        scope,\n        caller,\n        invocation,\n        members.grant_hash,\n        members.artifact_digest,\n        format_bytes,\n        canonical_request,\n    )",
        "    return (scope, caller, invocation, members.grant_hash, members.artifact_digest, "
        "format_bytes)",
    ),
    (
        "recovery_omit_operation",
        "facade",
        "    canonical_request = _request_jcs(members.operation, members.cast_arguments, bounds)",
        '    canonical_request = _request_jcs("process", members.cast_arguments, bounds)',
    ),
    (
        "recovery_omit_arguments",
        "facade",
        "    canonical_request = _request_jcs(members.operation, members.cast_arguments, bounds)",
        "    canonical_request = _request_jcs(members.operation, JNull(), bounds)",
    ),
    (
        "request_tag_erasure",
        "request",
        "    projected = _unwrap(typed_project(cast_arguments))",
        "    projected = cast_arguments",
    ),
    (
        "recovery_skip_request_binding",
        "facade",
        "        if not v2._bytes_equal(actual, expected_request_hash):",
        "        if False:",
    ),
    (
        "recovery_include_proof_id",
        "facade",
        "        return _recovery_fingerprint_body(members, b, facts.request_hash)",
        '        values = _recovery_values(members, b)\n        actual = _unwrap(sha256(REQUEST_PREFIX_V2, values[-1]))\n        if not v2._bytes_equal(actual, facts.request_hash):\n            _fail("artifact recovery: request binding")\n        return hash_framed(RECOVERY_PREFIX, values + (_unwrap(str_utf8(facts.proof_id)),))',
    ),
    (
        "recovery_include_proof_issued_at",
        "facade",
        "        return _recovery_fingerprint_body(members, b, facts.request_hash)",
        '        values = _recovery_values(members, b)\n        actual = _unwrap(sha256(REQUEST_PREFIX_V2, values[-1]))\n        if not v2._bytes_equal(actual, facts.request_hash):\n            _fail("artifact recovery: request binding")\n        return hash_framed(RECOVERY_PREFIX, values + (str(facts.proof_issued_at).encode("ascii"),))',
    ),
    (
        "recovery_include_matched_audience",
        "facade",
        "        return _recovery_fingerprint_body(members, b, facts.request_hash)",
        '        values = _recovery_values(members, b)\n        actual = _unwrap(sha256(REQUEST_PREFIX_V2, values[-1]))\n        if not v2._bytes_equal(actual, facts.request_hash):\n            _fail("artifact recovery: request binding")\n        return hash_framed(RECOVERY_PREFIX, values + (_unwrap(str_utf8(facts.matched_audience)),))',
    ),
    (
        "recovery_include_holder_thumbprint",
        "facade",
        "        return _recovery_fingerprint_body(members, b, facts.request_hash)",
        '        values = _recovery_values(members, b)\n        actual = _unwrap(sha256(REQUEST_PREFIX_V2, values[-1]))\n        if not v2._bytes_equal(actual, facts.request_hash):\n            _fail("artifact recovery: request binding")\n        return hash_framed(RECOVERY_PREFIX, values + (facts.holder_thumbprint,))',
    ),
    (
        "shared_grant_nonzero",
        "facade",
        "    _require_artifact_digest(facts.grant_hash)",
        "    pass",
    ),
    (
        "shared_artifact_nonzero",
        "facade",
        "    _require_artifact_digest(facts.artifact_digest)",
        "    pass",
    ),
    (
        "recovery_wrong_version_magnitude",
        "facade",
        '    if (\n        not v2._is_int(facts.version)\n        or facts.version != 2\n        or facts.authorization != "not_evaluated"\n    ):',
        '    if (\n        not v2._is_int(facts.version)\n        or facts.version != 2\n        or facts.authorization != "not_evaluated"\n        or abs(facts.version) > _unwrap(bounds_resolve(bounds, "integer_magnitude"))\n    ):',
    ),
    (
        "recovery_wrong_grant_time_magnitude",
        "facade",
        "    if not v2._coherent_times(facts.issued_at, facts.not_before, facts.expires_at):",
        '    if not v2._coherent_times(facts.issued_at, facts.not_before, facts.expires_at) or any(abs(value) > _unwrap(bounds_resolve(bounds, "integer_magnitude")) for value in (facts.issued_at, facts.not_before, facts.expires_at)):',
    ),
    (
        "recovery_wrong_proof_time_magnitude",
        "facade",
        "    if not v2._is_int(facts.proof_issued_at):",
        '    if not v2._is_int(facts.proof_issued_at) or abs(facts.proof_issued_at) > _unwrap(bounds_resolve(bounds, "integer_magnitude")):',
    ),
]


def test_unchanged_recovery_source_clone_matches_independent_bytes() -> None:
    data = verified_corpus()
    needle = 'RECOVERY_PREFIX = b"BAP-ARTIFACT-PROOF\\x00RECOVERY\\x00"'
    _, module = mutant_pair("recovery_control", "framing", needle, needle)
    assert observations(module, data) + guard_observations(module, data) == baseline()


@pytest.mark.parametrize(
    ("name", "owner", "needle", "replacement"), MUTATIONS, ids=[row[0] for row in MUTATIONS]
)
def test_recovery_mutation_is_killed(name: str, owner: str, needle: str, replacement: str) -> None:
    data = verified_corpus()
    _, module = mutant_pair("recovery_" + name, owner, needle, replacement)
    reference = baseline()
    actual = observations(module, data) + guard_observations(module, data)
    changed = [
        (before[0], before[1])
        for before, after in zip(reference, actual, strict=True)
        if before != after
    ]
    assert changed, name
    print(f"recovery mutation {name}: counterexample={changed[0][0]}/{changed[0][1]}")
