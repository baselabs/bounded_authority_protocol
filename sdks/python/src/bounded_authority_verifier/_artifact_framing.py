"""Private detached-artifact framing; no arbitrary public record encoder."""

from __future__ import annotations

import hashlib

from .error import _fail

ARTIFACT_PREFIX = b"BAP-ARTIFACT-PROOF\x00ARTIFACT\x00"
RECOVERY_PREFIX = b"BAP-ARTIFACT-PROOF\x00RECOVERY\x00"
INGESTION_PREFIX = b"BAP-ARTIFACT-PROOF\x00INGESTION\x00"
_MAX_LENGTH = (1 << 64) - 1


def length_prefix(value: bytes) -> bytes:
    """L uses an unsigned 64-bit byte count; callers keep each value separately bounded."""
    if len(value) > _MAX_LENGTH:
        _fail("artifact framing: length overflow")
    return len(value).to_bytes(8, "big")


def hash_framed(prefix: bytes, values: tuple[bytes, ...]) -> bytes:
    # Validate all lengths before constructing the hash or forming any aggregate buffer.
    total_length = len(prefix) + framed_size(values)
    if total_length > _MAX_LENGTH:
        _fail("artifact framing: aggregate overflow")
    lengths = tuple(length_prefix(value) for value in values)
    digest = hashlib.sha256()
    digest.update(prefix)
    for length, value in zip(lengths, values, strict=True):
        digest.update(length)
        digest.update(value)
    return digest.digest()


def framed_size(values: tuple[bytes, ...]) -> int:
    """One arithmetic owner for the byte size of a sequence of L64-framed values."""
    return sum(8 + len(value) for value in values)


def _framed_values(values: tuple[bytes, ...]) -> bytes:
    # Only used after hash_ingestion's complete aggregate preflight.
    return b"".join(part for value in values for part in (length_prefix(value), value))


def hash_ingestion(
    fact_values: tuple[bytes, ...],
    record_values: tuple[bytes, ...],
    retention_tag: bytes,
    retained_values: tuple[bytes, ...],
) -> bytes:
    """The purpose-specific nested ingestion construction; no public arbitrary-map encoder."""
    total_length = (
        len(INGESTION_PREFIX)
        + 8
        + framed_size(fact_values)
        + 8
        + framed_size(record_values)
        + len(retention_tag)
        + framed_size(retained_values)
    )
    if total_length > _MAX_LENGTH:
        _fail("artifact framing: ingestion aggregate overflow")
    # Aggregate refusal precedes every unsigned length and hash initialization.
    facts_bytes = _framed_values(fact_values)
    record_bytes = _framed_values(record_values)
    digest = hashlib.sha256()
    for part in (
        INGESTION_PREFIX,
        length_prefix(facts_bytes),
        facts_bytes,
        length_prefix(record_bytes),
        record_bytes,
        retention_tag,
    ):
        digest.update(part)
    for value in retained_values:
        digest.update(length_prefix(value))
        digest.update(value)
    return digest.digest()
