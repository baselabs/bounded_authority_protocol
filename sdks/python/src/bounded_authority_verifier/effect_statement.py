# SPDX-License-Identifier: Apache-2.0
"""A signed effect statement for one operation in an approval document."""

from dataclasses import dataclass
from hashlib import sha256

from . import approval_document as approval
from . import content_assertion
from .approval_document import (
    _b64,
    _bounds,
    _canonical,
    _digest,
    _identifier,
    _limit,
    _num,
    _object,
    _string,
    _tag,
    _trying,
    _unhash,
)
from .bounds import Bounds
from .error import Result, _fail, _require, _unwrap
from .facts import GrantDecoded
from .jcs import jcs_encode
from .json_alg import JInt, JNull, JObject, JString
from .v1 import HistoricalPublicKey

_PROFILE = "io.bounded-authority/effect-statement"


@dataclass(frozen=True, repr=False)
class Statement:
    """An application's canonical statement content."""

    application: str
    operation: str
    request: tuple[str, bytes]
    target: tuple[str, str]
    preconditions: bytes | None
    purpose: str
    effect: str


@dataclass(frozen=True, repr=False)
class Expected:
    """Caller-selected attestor and expected effect bindings."""

    document_digest: bytes
    attestor: HistoricalPublicKey
    issuer: str
    audience: str
    purpose: str
    time: int
    bounds: Bounds | None = None


@dataclass(frozen=True, repr=False)
class Facts:
    """Authenticated statement content and its matching document."""

    version: int
    assertion_digest: bytes
    document_digest: bytes
    attestor_key_id: str
    application: str
    operation: str
    request: tuple[str, bytes]
    target: tuple[str, str]
    preconditions: bytes | None
    purpose: str
    effect: str
    trust: str = "not_evaluated"


def _grant_digest(payload: bytes) -> bytes:
    return sha256(b"BAP-EFFECT-STATEMENT\0GRANT\0" + payload).digest()


def grant_digest(payload: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash the exact payload of an approved standing grant."""

    def body() -> bytes:
        b = _bounds(bounds)
        approval._payload(_canonical(payload, b), b)
        return _grant_digest(payload)

    return _trying(body)


def profile_digest() -> bytes:
    """Return the digest to use in the content assertion claims."""
    return sha256(_PROFILE.encode()).digest()


def _decode(content: bytes, bounds: Bounds) -> Statement:
    fields = _object(
        _canonical(content, bounds),
        "v profile application operation request target preconditions purpose effect",
    )
    _require(_num(fields["v"]) == 1 and _string(fields["profile"]) == _PROFILE)
    application = _identifier(_string(fields["application"]), bounds)
    operation = _string(fields["operation"])
    _require(
        1 <= len(operation) <= _limit(bounds, "operation_bytes")
        and all(32 <= ord(c) <= 126 for c in operation)
    )
    purpose = _identifier(_string(fields["purpose"]), bounds)
    request = _object(fields["request"], "kind digest")
    kind = _string(request["kind"])
    _require(kind in ("invocation", "grant"))
    target = _object(fields["target"], "id version")
    target_id = _identifier(_string(target["id"]), bounds)
    version = _identifier(_string(target["version"]), bounds)
    conditions = fields["preconditions"]
    effect = _string(fields["effect"])
    _require(bool(effect))
    return Statement(
        application,
        operation,
        (kind, _unhash(request["digest"])),
        (target_id, version),
        None if isinstance(conditions, JNull) else _unhash(conditions),
        purpose,
        effect,
    )


def decode(content: bytes, bounds: Bounds | None = None) -> Result[Statement]:
    """Decode a closed, canonical statement."""
    return _trying(lambda: _decode(content, _bounds(bounds)))


def encode(statement: Statement, bounds: Bounds | None = None) -> Result[bytes]:
    """Encode the exact bytes to bind in a content assertion."""

    def body() -> bytes:
        if type(statement) is not Statement:
            _fail()
        b = _bounds(bounds)
        if type(statement.request) is not tuple or len(statement.request) != 2:
            _fail()
        if type(statement.target) is not tuple or len(statement.target) != 2:
            _fail()
        kind, request = statement.request
        target_id, version = statement.target
        content = JObject(
            {
                "v": JInt(1),
                "profile": _tag(_PROFILE),
                "application": _tag(statement.application),
                "operation": _tag(statement.operation),
                "request": JObject({"kind": _tag(kind), "digest": JString(_b64(_digest(request)))}),
                "target": JObject({"id": _tag(target_id), "version": _tag(version)}),
                "preconditions": JNull()
                if statement.preconditions is None
                else JString(_b64(_digest(statement.preconditions))),
                "purpose": _tag(statement.purpose),
                "effect": _tag(statement.effect),
            }
        )
        encoded = _unwrap(jcs_encode(content, b))
        _decode(encoded, b)
        return encoded

    return _trying(body)


def _verify(
    document: bytes,
    decoded: tuple[approval.Document, GrantDecoded],
    assertion: bytes,
    content: bytes,
    expected: Expected,
    b: Bounds,
) -> Facts:
    """Verify a statement over the exact bytes of an already decoded document."""
    doc, grant = decoded
    document_hash = sha256(approval._DOCUMENT_DOMAIN + document).digest()
    _require(_digest(expected.document_digest) == document_hash)
    statement = _decode(content, b)
    _require(
        statement.application == doc.context.application and statement.purpose == expected.purpose
    )
    form, binding = doc.form
    request = (
        ("invocation", binding) if form == "one_operation" else ("grant", _grant_digest(doc.grant))
    )
    _require(statement.request == request)
    assertion_hash = _unwrap(content_assertion.assertion_digest(assertion, b))
    _require(dict(doc.effects).get(statement.operation) == assertion_hash)
    facts = _unwrap(
        content_assertion.verify_assertion(
            assertion,
            content_assertion.ExpectedContentAssertion(
                attestor=expected.attestor,
                issuer=expected.issuer,
                audience=expected.audience,
                subject=grant.grant_id,
                profile=_PROFILE,
                profile_digest=profile_digest(),
                content_digest=_unwrap(content_assertion.content_digest(content, b)),
                now=expected.time,
                bounds=b,
            ),
        )
    )
    return Facts(
        1,
        assertion_hash,
        document_hash,
        facts.attestor_key_id,
        statement.application,
        statement.operation,
        statement.request,
        statement.target,
        statement.preconditions,
        statement.purpose,
        statement.effect,
    )


def verify(document: bytes, assertion: bytes, content: bytes, expected: Expected) -> Result[Facts]:
    """Verify one statement against the exact approved document and trusted attestor."""

    def body() -> Facts:
        if type(expected) is not Expected:
            _fail()
        b = _bounds(expected.bounds)
        return _verify(document, approval._decode(document, b), assertion, content, expected, b)

    return _trying(body)
