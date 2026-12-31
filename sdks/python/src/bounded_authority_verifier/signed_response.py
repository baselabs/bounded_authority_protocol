"""Independent Python implementation of ``bap-signed-response/http/1``.

The wire and verification behavior in this module is derived from
``spec/bap-signed-response-http-v1.md``. The profile is explicitly selected, pure, and
non-authorizing. It consults no clock. Private keys and signer callbacks never enter this package.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import cast

from .base64url import base64url_decode, base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import CompactSegments, SigningInput, _parse_compact, assemble_segments
from .ed25519 import _ed25519_verify, _import_public_key, sha256
from .error import Ok, Result, _fail, _unwrap
from .facts import SignedResponseDecoded, SignedResponseFacts
from .jcs import jcs_encode
from .json_alg import JArray, JInt, JObject, JString, Tagged, json_decode, str_utf8, utf8_str
from .jwk import jwk_from_public_key, thumbprint_raw
from .role_attestation import (
    _bytes_equal,
    _closed_shape,
    _is_int,
    _is_string_or_uri,
    _is_well_formed,
    _project_base64url_decoded_size,
    _trying,
)
from .v1 import HistoricalPublicKey

ALG = "EdDSA"
SIGNED_RESPONSE_TYP = "ba+signed-response"
SIGNED_RESPONSE_PROFILE = "bap-signed-response/http/1"
BODY_PREFIX = b"BAP1-RESPONSE-BODY\x00"
VERSION = 1
ZERO_DIGEST = bytes(32)
PROVENANCE_TOKENS = 8
TOKEN_BYTES = 256

_KID_CHARSET = re.compile(r"[A-Za-z0-9._~-]+")
_TOKEN_CHARSET = re.compile(r"[A-Za-z0-9._~:@/+=\-]+")
_SIGNATURE_BYTES = 64
_SIGNATURE_SEGMENT_BYTES = len(_unwrap(base64url_encode(bytes(_SIGNATURE_BYTES))))
_PAYLOAD_KEYS = {
    "aud",
    "body_digest",
    "context_digest",
    "iat",
    "iss",
    "provenance",
    "request_digest",
    "status",
    "v",
}


@dataclass(frozen=True)
class SignedResponse:
    """Responder claims binding an HTTP status, body, request and context digest."""

    responder_key_id: str
    iss: str
    aud: str
    iat: int
    status: int
    request_digest: bytes
    content: bytes
    context_digest: bytes
    provenance: tuple[str, ...]


@dataclass(frozen=True)
class ExpectedSignedResponse:
    """Already-trusted responder and explicit expected response bindings."""

    responder: HistoricalPublicKey
    issuer: str
    audience: str
    request_digest: bytes
    status: int
    content: bytes
    context_digest: bytes
    bounds: Bounds


def _compact_bounds(value: Bounds | None) -> Bounds:
    b = _unwrap(coerce_bounds(value if value is not None else MAXIMUM_BOUNDS))
    if _unwrap(bounds_resolve(b, "decoded_segment_bytes")) < _SIGNATURE_BYTES:
        _fail("signed response: decoded signature bound")
    if _unwrap(bounds_resolve(b, "encoded_segment_bytes")) < _SIGNATURE_SEGMENT_BYTES:
        _fail("signed response: encoded signature bound")
    return b


def _kid(value: str, bounds: Bounds) -> str:
    if not isinstance(value, str) or not _is_well_formed(value):
        _fail("signed response: kid Unicode")
    if not (1 <= len(_unwrap(str_utf8(value))) <= _unwrap(bounds_resolve(bounds, "kid_bytes"))):
        _fail("signed response: kid bytes")
    if _KID_CHARSET.fullmatch(value) is None:
        _fail("signed response: kid charset")
    return value


def _identifier(value: str, bounds: Bounds) -> str:
    if not isinstance(value, str) or not _is_well_formed(value) or not _is_string_or_uri(value):
        _fail("signed response: StringOrUri")
    if not (
        1 <= len(_unwrap(str_utf8(value))) <= _unwrap(bounds_resolve(bounds, "identifier_bytes"))
    ):
        _fail("signed response: identifier bytes")
    return value


def _integer(value: object, bounds: Bounds) -> int:
    if not _is_int(value):
        _fail("signed response: integer")
    assert isinstance(value, int)
    if abs(value) > _unwrap(bounds_resolve(bounds, "integer_magnitude")):
        _fail("signed response: integer magnitude")
    return value


def _status(value: object) -> int:
    if not _is_int(value):
        _fail("signed response: status integer")
    assert isinstance(value, int)
    if not 200 <= value <= 599:
        _fail("signed response: status range")
    return value


def _digest(value: object) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        _fail("signed response: digest width")
    assert isinstance(value, bytes)
    return value


def _nonzero_digest(value: object) -> bytes:
    raw = _digest(value)
    if _bytes_equal(raw, ZERO_DIGEST):
        _fail("signed response: zero digest")
    return raw


def _content(value: object, bounds: Bounds) -> bytes:
    if not isinstance(value, bytes):
        _fail("signed response: content bytes")
    assert isinstance(value, bytes)
    if len(value) > _unwrap(bounds_resolve(bounds, "response_body_bytes")):
        _fail("signed response: response_body_bytes")
    return value


def _provenance(tokens: object) -> tuple[str, ...]:
    if not isinstance(tokens, (tuple, list)):
        _fail("signed response: provenance list")
    items = cast(tuple[object, ...] | list[object], tokens)
    if len(items) > PROVENANCE_TOKENS:
        _fail("signed response: provenance count")
    accepted: list[str] = []
    for token in items:
        if not isinstance(token, str) or not token.isascii():
            _fail("signed response: provenance token type")
        if not (1 <= len(token) <= TOKEN_BYTES) or _TOKEN_CHARSET.fullmatch(token) is None:
            _fail("signed response: provenance token")
        accepted.append(token)
    if len(set(accepted)) != len(accepted):
        _fail("signed response: provenance duplicate")
    return tuple(accepted)


def _json_identifier(value: Tagged | None, bounds: Bounds) -> str:
    if not isinstance(value, JString):
        _fail("signed response: identifier string")
    assert isinstance(value, JString)
    return _identifier(_unwrap(utf8_str(value.v)), bounds)


def _json_integer(value: Tagged | None, bounds: Bounds) -> int:
    if not isinstance(value, JInt):
        _fail("signed response: integer claim")
    assert isinstance(value, JInt)
    return _integer(value.v, bounds)


def _json_digest(value: Tagged | None) -> bytes:
    if not isinstance(value, JString):
        _fail("signed response: digest string")
    assert isinstance(value, JString)
    return _digest(_unwrap(base64url_decode(value.v)))


def _json_provenance(value: Tagged | None) -> tuple[str, ...]:
    if not isinstance(value, JArray):
        _fail("signed response: provenance array")
    assert isinstance(value, JArray)
    tokens: list[str] = []
    for item in value.v:
        if not isinstance(item, JString):
            _fail("signed response: provenance item")
        assert isinstance(item, JString)
        tokens.append(_unwrap(utf8_str(item.v)))
    return _provenance(tokens)


def _preflight(compact: bytes, bounds: Bounds) -> None:
    if not isinstance(compact, bytes) or len(compact) == 0:
        _fail("signed response: compact bytes")
    if len(compact) > _unwrap(bounds_resolve(bounds, "anchor_bytes")):
        _fail("signed response: anchor_bytes")
    if len(compact) > _unwrap(bounds_resolve(bounds, "compact_bytes")):
        _fail("signed response: compact_bytes")
    segments = compact.split(b".")
    if len(segments) != 3 or any(len(segment) == 0 for segment in segments):
        _fail("signed response: compact shape")
    encoded_limit = _unwrap(bounds_resolve(bounds, "encoded_segment_bytes"))
    decoded_limit = _unwrap(bounds_resolve(bounds, "decoded_segment_bytes"))
    for segment in segments:
        if len(segment) > encoded_limit:
            _fail("signed response: encoded segment")
        if _project_base64url_decoded_size(len(segment)) > decoded_limit:
            _fail("signed response: decoded segment")


def _header(segments: CompactSegments, bounds: Bounds) -> str:
    value = _unwrap(json_decode(segments.protected_bytes, bounds))
    if not isinstance(value, JObject) or set(value.v) != {"alg", "kid", "typ"}:
        _fail("signed response: header members")
    assert isinstance(value, JObject)
    alg = value.v.get("alg")
    typ = value.v.get("typ")
    kid = value.v.get("kid")
    if not isinstance(alg, JString) or _unwrap(utf8_str(alg.v)) != ALG:
        _fail("signed response: alg")
    if not isinstance(typ, JString) or _unwrap(utf8_str(typ.v)) != SIGNED_RESPONSE_TYP:
        _fail("signed response: typ")
    if not isinstance(kid, JString):
        _fail("signed response: kid")
    assert isinstance(kid, JString)
    result = _kid(_unwrap(utf8_str(kid.v)), bounds)
    if not _bytes_equal(_unwrap(jcs_encode(value, bounds)), segments.protected_bytes):
        _fail("signed response: canonical header")
    return result


def _payload(segments: CompactSegments, bounds: Bounds) -> JObject:
    value = _unwrap(json_decode(segments.payload_bytes, bounds))
    if not isinstance(value, JObject) or set(value.v) != _PAYLOAD_KEYS:
        _fail("signed response: payload members")
    assert isinstance(value, JObject)
    version = value.v.get("v")
    if not isinstance(version, JInt) or version.v != VERSION:
        _fail("signed response: version")
    _json_identifier(value.v.get("iss"), bounds)
    _json_identifier(value.v.get("aud"), bounds)
    _json_integer(value.v.get("iat"), bounds)
    status = value.v.get("status")
    if not isinstance(status, JInt):
        _fail("signed response: status claim")
    assert isinstance(status, JInt)
    _status(status.v)
    _nonzero_digest(_json_digest(value.v.get("request_digest")))
    _json_digest(value.v.get("body_digest"))
    _nonzero_digest(_json_digest(value.v.get("context_digest")))
    _json_provenance(value.v.get("provenance"))
    if not _bytes_equal(_unwrap(jcs_encode(value, bounds)), segments.payload_bytes):
        _fail("signed response: canonical payload")
    return value


def _parse(compact: bytes, bounds: Bounds) -> tuple[CompactSegments, str, JObject]:
    _preflight(compact, bounds)
    segments = _parse_compact(compact, bounds)
    kid = _header(segments, bounds)
    payload = _payload(segments, bounds)
    return segments, kid, payload


def _projected_compact_bounds(signing: SigningInput, bounds: Bounds) -> None:
    encoded_limit = _unwrap(bounds_resolve(bounds, "encoded_segment_bytes"))
    decoded_limit = _unwrap(bounds_resolve(bounds, "decoded_segment_bytes"))
    for segment in (signing.protected_segment, signing.payload_segment):
        if len(segment) > encoded_limit:
            _fail("signed response: projected segment")
        if _project_base64url_decoded_size(len(segment)) > decoded_limit:
            _fail("signed response: projected decoded segment")
    projected = (
        len(signing.protected_segment)
        + 1
        + len(signing.payload_segment)
        + 1
        + _SIGNATURE_SEGMENT_BYTES
    )
    if projected > _unwrap(bounds_resolve(bounds, "compact_bytes")):
        _fail("signed response: projected compact")
    if projected > _unwrap(bounds_resolve(bounds, "anchor_bytes")):
        _fail("signed response: projected anchor")


def _body_digest(content: bytes) -> bytes:
    return _unwrap(sha256(BODY_PREFIX, content))


@_closed_shape
def body_digest(content: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash bounded response bytes with the signed-response body domain separator."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        return _body_digest(_content(content, b))

    return _trying(body)


@_closed_shape
def response_signing_input(
    response: SignedResponse, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Validate response claims and return exact JWS signing input."""

    def body() -> SigningInput:
        b = _compact_bounds(bounds)
        kid = _kid(response.responder_key_id, b)
        iss = _identifier(response.iss, b)
        aud = _identifier(response.aud, b)
        iat = _integer(response.iat, b)
        status = _status(response.status)
        request = _nonzero_digest(response.request_digest)
        context = _nonzero_digest(response.context_digest)
        content = _content(response.content, b)
        tokens = _provenance(response.provenance)
        header: dict[str, Tagged] = {
            "alg": JString(_unwrap(str_utf8(ALG))),
            "kid": JString(_unwrap(str_utf8(kid))),
            "typ": JString(_unwrap(str_utf8(SIGNED_RESPONSE_TYP))),
        }
        payload: dict[str, Tagged] = {
            "aud": JString(_unwrap(str_utf8(aud))),
            "body_digest": JString(_unwrap(base64url_encode(_body_digest(content)))),
            "context_digest": JString(_unwrap(base64url_encode(context))),
            "iat": JInt(iat),
            "iss": JString(_unwrap(str_utf8(iss))),
            "provenance": JArray(tuple(JString(_unwrap(str_utf8(token))) for token in tokens)),
            "request_digest": JString(_unwrap(base64url_encode(request))),
            "status": JInt(status),
            "v": JInt(VERSION),
        }
        signing = SigningInput(
            kind="signed_response",
            protected_segment=_unwrap(base64url_encode(_unwrap(jcs_encode(JObject(header), b)))),
            payload_segment=_unwrap(base64url_encode(_unwrap(jcs_encode(JObject(payload), b)))),
        )
        _projected_compact_bounds(signing, b)
        return signing

    return _trying(body)


@_closed_shape
def assemble_signed_response_compact(
    signing_input: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate signed-response bytes using a supplied signature."""

    def body() -> bytes:
        b = _compact_bounds(bounds)
        if signing_input.kind != "signed_response":
            _fail("signed response: signing kind")
        _projected_compact_bounds(signing_input, b)
        assembled = assemble_segments(signing_input, signature)
        if not isinstance(assembled, Ok):
            _fail("signed response: assembly")
        assert isinstance(assembled, Ok)
        _parse(assembled.value, b)
        return assembled.value

    return _trying(body)


@_closed_shape
def decode_response(compact: bytes, bounds: Bounds | None = None) -> Result[SignedResponseDecoded]:
    """Parse response claims without evaluating signature or trust."""

    def body() -> SignedResponseDecoded:
        b = _compact_bounds(bounds)
        _segments, kid, payload = _parse(compact, b)
        status = payload.v.get("status")
        assert isinstance(status, JInt)
        return SignedResponseDecoded(
            version=VERSION,
            responder_key_id=kid,
            iss=_json_identifier(payload.v.get("iss"), b),
            aud=_json_identifier(payload.v.get("aud"), b),
            iat=_json_integer(payload.v.get("iat"), b),
            status=status.v,
            request_digest=_json_digest(payload.v.get("request_digest")),
            body_digest=_json_digest(payload.v.get("body_digest")),
            context_digest=_json_digest(payload.v.get("context_digest")),
            provenance=_json_provenance(payload.v.get("provenance")),
        )

    return _trying(body)


def _expected(expected: ExpectedSignedResponse, bounds: Bounds) -> None:
    key = expected.responder
    if not isinstance(key, HistoricalPublicKey):
        _fail("signed response: responder")
    _kid(key.key_id, bounds)
    if not isinstance(key.public_key, bytes) or len(key.public_key) != 32:
        _fail("signed response: responder key width")
    valid_from = _integer(key.valid_from, bounds)
    if key.valid_before is not None and _integer(key.valid_before, bounds) <= valid_from:
        _fail("signed response: responder window")
    _identifier(expected.issuer, bounds)
    _identifier(expected.audience, bounds)
    _nonzero_digest(expected.request_digest)
    _nonzero_digest(expected.context_digest)
    _status(expected.status)
    _content(expected.content, bounds)


@_closed_shape
def verify_response(
    compact: bytes, expected: ExpectedSignedResponse
) -> Result[SignedResponseFacts]:
    """Order (REQ-SR1-VERIFY-order): context with no hashing, structure, bindings, containment,
    signature, then the body digest computed once from the received content."""

    def body() -> SignedResponseFacts:
        if not isinstance(expected, ExpectedSignedResponse):
            _fail("signed response: expected shape")
        b = _compact_bounds(expected.bounds)
        _expected(expected, b)
        segments, kid, payload = _parse(compact, b)
        responder = expected.responder
        if kid != responder.key_id:
            _fail("signed response: responder key id")
        iss = _json_identifier(payload.v.get("iss"), b)
        aud = _json_identifier(payload.v.get("aud"), b)
        if (iss, aud) != (expected.issuer, expected.audience):
            _fail("signed response: expected identities")
        status = payload.v.get("status")
        assert isinstance(status, JInt)
        if status.v != expected.status:
            _fail("signed response: expected status")
        request = _json_digest(payload.v.get("request_digest"))
        context = _json_digest(payload.v.get("context_digest"))
        if not _bytes_equal(request, expected.request_digest):
            _fail("signed response: expected request digest")
        if not _bytes_equal(context, expected.context_digest):
            _fail("signed response: expected context digest")
        iat = _json_integer(payload.v.get("iat"), b)
        if iat < responder.valid_from:
            _fail("signed response: key window start")
        if responder.valid_before is not None and iat >= responder.valid_before:
            _fail("signed response: key window end")
        fingerprint = _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(responder.public_key))))
        key = _import_public_key(responder.public_key)
        if not _ed25519_verify(segments.signing_input, segments.signature, key):
            _fail("signed response: signature")
        asserted_body = _json_digest(payload.v.get("body_digest"))
        if not _bytes_equal(asserted_body, _body_digest(expected.content)):
            _fail("signed response: body digest")
        return SignedResponseFacts(
            version=VERSION,
            responder_key_id=kid,
            responder_key_fingerprint=fingerprint,
            iss=iss,
            aud=aud,
            iat=iat,
            status=status.v,
            request_digest=request,
            body_digest=asserted_body,
            context_digest=context,
            provenance=_json_provenance(payload.v.get("provenance")),
            digest=_unwrap(sha256(compact)),
        )

    return _trying(body)


@_closed_shape
def response_digest(compact: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash exact signed-response compact bytes after validating their structure."""

    def body() -> bytes:
        b = _compact_bounds(bounds)
        _parse(compact, b)
        return _unwrap(sha256(compact))

    return _trying(body)
