# SPDX-License-Identifier: Apache-2.0
"""Approval documents, revision 2: an exact grant with the digest of the host's own terms.

``approval_document`` supplies the values that are the same in both revisions: grant payloads,
invocation digests, challenges and answer encoding.
"""

from dataclasses import dataclass, field, fields
from hashlib import sha256

from . import approval_document as approval
from . import effect_statement
from .approval_document import (
    GrantTerms,
    _b64,
    _bounds,
    _canonical,
    _digest,
    _object,
    _trying,
    _unhash,
)
from .bounds import Bounds
from .compact import SigningInput
from .error import Result, _fail, _require, _unwrap
from .facts import GrantDecoded
from .jcs import jcs_encode
from .json_alg import JString

_MEMBERS = approval._DOCUMENT_MEMBERS + " terms_digest"


@dataclass(frozen=True, repr=False)
class Document(approval.Document):
    """An approval document and the 32-byte digest of the host's terms."""

    terms_digest: bytes = field(kw_only=True)


@dataclass(frozen=True, repr=False)
class ExpectedAnswer(approval.ExpectedAnswer):
    """Required answer context and the digest the host computes from its own stored terms."""

    terms_digest: bytes = field(kw_only=True)


@dataclass(frozen=True, repr=False)
class AnswerFacts(approval.AnswerFacts):
    """Authenticated choice and the terms digest that it covers."""

    terms_digest: bytes = field(kw_only=True)


def _decode(
    document: bytes, bounds: Bounds
) -> tuple[tuple[approval.Document, GrantDecoded], bytes]:
    members = _object(_canonical(document, bounds), _MEMBERS)
    terms_digest = _unhash(members["terms_digest"])
    return approval._document(members, 2, bounds), terms_digest


def encode(document: Document, bounds: Bounds | None = None) -> Result[bytes]:
    """Encode the proposed grant, its approval terms and the host terms digest."""

    def body() -> bytes:
        if type(document) is not Document:
            _fail()
        b = _bounds(bounds)
        terms_digest = JString(_b64(_digest(document.terms_digest)))
        wire = approval._wire(document, 2, {"terms_digest": terms_digest}, b)
        encoded = _unwrap(jcs_encode(wire, b))
        _decode(encoded, b)
        return encoded

    return _trying(body)


def decode(document: bytes, bounds: Bounds | None = None) -> Result[Document]:
    """Decode a canonical revision 2 document."""

    def body() -> Document:
        (shared, _), terms_digest = _decode(document, _bounds(bounds))
        values = {item.name: getattr(shared, item.name) for item in fields(shared)}
        return Document(**values, terms_digest=terms_digest)

    return _trying(body)


def decode_grant(document: bytes, bounds: Bounds | None = None) -> Result[GrantTerms]:
    """Decode the proposed grant's terms."""
    return _trying(lambda: approval._terms(_decode(document, _bounds(bounds))[0][1]))


def digest(document: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash the exact bytes of a validated revision 2 document."""

    def body() -> bytes:
        _decode(document, _bounds(bounds))
        return sha256(approval._DOCUMENT_DOMAIN + document).digest()

    return _trying(body)


def verify_answer(document: bytes, answer: bytes, expected: ExpectedAnswer) -> Result[AnswerFacts]:
    """Authenticate the expected choice and require the caller's terms digest."""

    def body() -> AnswerFacts:
        if type(expected) is not ExpectedAnswer:
            _fail()
        b = _bounds(expected.bounds)
        decoded, terms_digest = _decode(document, b)
        _require(_digest(expected.terms_digest) == terms_digest)
        facts = approval._verify_decoded(document, decoded, answer, expected, b)
        values = {item.name: getattr(facts, item.name) for item in fields(facts)}
        values["version"] = 2
        return AnswerFacts(**values, terms_digest=terms_digest)

    return _trying(body)


def grant_signing_input(
    document: bytes, terms_digest: bytes, key_id: str, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Produce an issuer signing input when the document carries the caller's terms digest."""

    def body() -> SigningInput:
        b = _bounds(bounds)
        (shared, grant), approved = _decode(document, b)
        _require(_digest(terms_digest) == approved)
        return approval._signing_input(shared, grant, key_id, b)

    return _trying(body)


def verify_effect_statement(
    document: bytes, assertion: bytes, content: bytes, expected: effect_statement.Expected
) -> Result[effect_statement.Facts]:
    """Verify one statement against a revision 2 document and trusted attestor."""

    def body() -> effect_statement.Facts:
        if type(expected) is not effect_statement.Expected:
            _fail()
        b = _bounds(expected.bounds)
        decoded, _ = _decode(document, b)
        return effect_statement._verify(document, decoded, assertion, content, expected, b)

    return _trying(body)
