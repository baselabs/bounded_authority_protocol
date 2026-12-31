"""Shared facts validation with real verified controls and malformed native values."""

from typing import Any

import pytest

from bounded_authority_verifier import Bounds, Err, InvalidError, JNull, Ok
from bounded_authority_verifier import detached_artifact as artifact
from test_detached_artifact_mutations import mutant_pair
from test_recovery_fingerprint import context, make_arrival, replace_artifact_facts

DIGEST_FIELDS = (
    "issuer_key_fingerprint",
    "holder_thumbprint",
    "grant_hash",
    "request_hash",
    "artifact_digest",
)
BAD_NATIVE_VALUES = ("x" * 32, [1] * 32, bytearray([1] * 32), None)
BAD_NATIVE_IDS = ("str32", "list32", "bytearray32", "none")


def test_shared_facts_validator_accepts_real_verified_bytes_control() -> None:
    arrival = make_arrival(arguments=JNull())
    assert all(
        type(getattr(arrival.facts, field)) is bytes and len(getattr(arrival.facts, field)) == 32
        for field in DIGEST_FIELDS
    )
    assert artifact._validate_artifact_facts(arrival.facts, Bounds()) is None
    assert isinstance(artifact.recovery_fingerprint_for_facts(arrival.facts, context(arrival)), Ok)


@pytest.mark.parametrize("field", DIGEST_FIELDS)
@pytest.mark.parametrize("bad", BAD_NATIVE_VALUES, ids=BAD_NATIVE_IDS)
def test_shared_facts_validator_owns_native_digest_type(field: str, bad: Any) -> None:
    arrival = make_arrival(arguments=JNull())
    # Only the unmodified control has verified provenance; replacements are malformed values.
    facts = replace_artifact_facts(arrival.facts, **{field: bad})
    with pytest.raises(InvalidError):
        artifact._validate_artifact_facts(facts, Bounds())


@pytest.mark.parametrize("field", DIGEST_FIELDS)
@pytest.mark.parametrize("bad", BAD_NATIVE_VALUES, ids=BAD_NATIVE_IDS)
def test_public_facts_api_keeps_closed_native_type_refusal(field: str, bad: Any) -> None:
    arrival = make_arrival(arguments=JNull())
    facts = replace_artifact_facts(arrival.facts, **{field: bad})
    result = artifact.recovery_fingerprint_for_facts(facts, context(arrival))
    closed = (
        isinstance(result, Err) and str(result.error) == "invalid" and not hasattr(result, "value")
    )
    assert closed


@pytest.mark.parametrize("field", DIGEST_FIELDS)
@pytest.mark.parametrize("width", (0, 31, 33))
def test_shared_facts_validator_owns_digest_width(field: str, width: int) -> None:
    arrival = make_arrival(arguments=JNull())
    facts = replace_artifact_facts(arrival.facts, **{field: bytes([1]) * width})
    with pytest.raises(InvalidError):
        artifact._validate_artifact_facts(facts, Bounds())


@pytest.mark.parametrize("field", DIGEST_FIELDS)
def test_shared_facts_validator_preserves_nonzero_scope(field: str) -> None:
    arrival = make_arrival(arguments=JNull())
    facts = replace_artifact_facts(arrival.facts, **{field: bytes(32)})
    if field in ("grant_hash", "artifact_digest"):
        with pytest.raises(InvalidError):
            artifact._validate_artifact_facts(facts, Bounds())
    else:
        assert artifact._validate_artifact_facts(facts, Bounds()) is None


def test_shared_facts_native_type_guard_removal_is_killed() -> None:
    needle = "        if type(value) is not bytes or len(value) != 32:"
    _, control = mutant_pair("facts_native_type_control", "facade", needle, needle)
    _, mutant = mutant_pair(
        "facts_native_type_bypass", "facade", needle, "        if len(value) != 32:"
    )
    arrival = make_arrival(arguments=JNull())
    for module in (control, mutant):
        assert module._validate_artifact_facts(arrival.facts, Bounds()) is None
    observed = []
    for module in (control, mutant):
        outcomes = []
        for field in DIGEST_FIELDS:
            for value in BAD_NATIVE_VALUES:
                facts = replace_artifact_facts(arrival.facts, **{field: value})
                try:
                    module._validate_artifact_facts(facts, Bounds())
                except InvalidError:
                    outcomes.append("InvalidError")
                except TypeError:
                    outcomes.append("TypeError")
                else:
                    outcomes.append("accepted")
        observed.append(outcomes)
    assert observed[0] == ["InvalidError"] * 20
    assert "accepted" in observed[1]
