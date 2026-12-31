"""Candidate bap-content-assertion-es256/1 facade."""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from .bounds import Bounds
from .compact import SigningInput
from .content_assertion import (
    _ES256,
    _assemble_assertion,
    _assertion_digest,
    _decode_assertion,
    _signing_input,
    _successor_relation,
    _verify_assertion,
)
from .content_assertion import ContentAssertion as ContentAssertion
from .content_assertion import ExpectedContentAssertion as ExpectedContentAssertion
from .content_assertion import content_digest as content_digest
from .error import Result, _unwrap
from .facts import Es256ContentAssertionDecoded as ContentAssertionDecoded
from .facts import Es256ContentAssertionFacts as ContentAssertionFacts
from .role_attestation import _closed_shape, _trying

CONTENT_ASSERTION_TYP = "ba+content-assertion-es256"
CONTENT_ASSERTION_PROFILE = "bap-content-assertion-es256/1"


@_closed_shape
def assertion_signing_input(
    assertion: ContentAssertion, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Build the exact ES256 content assertion signing input."""
    return _trying(lambda: _signing_input(assertion, bounds, _ES256))


def assemble_compact(
    signing_input: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and validate a compact with a caller-supplied raw signature."""
    return _trying(lambda: _assemble_assertion(signing_input, signature, bounds, _ES256))


def decode_assertion(
    compact: bytes, bounds: Bounds | None = None
) -> Result[ContentAssertionDecoded]:
    """Decode structurally valid ES256 assertion claims."""
    return _trying(
        lambda: cast(ContentAssertionDecoded, _decode_assertion(compact, bounds, _ES256))
    )


def verify_assertion(
    compact: bytes, expected: ExpectedContentAssertion
) -> Result[ContentAssertionFacts]:
    """Verify an ES256 assertion against explicit expected inputs."""
    return _trying(
        lambda: cast(ContentAssertionFacts, _verify_assertion(compact, expected, _ES256))
    )


def assertion_digest(compact: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Validate structural framing and hash the exact compact bytes."""
    return _trying(lambda: _assertion_digest(compact, bounds, _ES256))


@dataclass(frozen=True)
class Succession:
    """The independently verified ES256 assertions in a consistent succession."""

    predecessor: ContentAssertionFacts
    successor: ContentAssertionFacts


def verify_successor(
    predecessor: bytes,
    predecessor_expected: ExpectedContentAssertion,
    successor: bytes,
    successor_expected: ExpectedContentAssertion,
) -> Result[Succession]:
    """Authenticate both ES256 compacts under independent expected contexts.

    Supply the predecessor's historical acceptance time and trusted key in its context.
    """

    def verify() -> Succession:
        previous = _unwrap(verify_assertion(predecessor, predecessor_expected))
        next_ = _unwrap(verify_assertion(successor, successor_expected))
        _successor_relation(previous, next_)
        return Succession(previous, next_)

    return _trying(verify)
