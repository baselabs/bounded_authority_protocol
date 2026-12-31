"""Independent Python implementation of ``bap-budget-window/1``.

The wire and verification behavior in this module is derived from ``spec/bap-budget-window-v1.md``.
The profile is explicitly selected, pure, and non-authorizing: verification checks signature and
window only, and ``allotment_headroom`` is the one money comparison. Private keys and signer
callbacks never enter this package.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, fields

from .base64url import base64url_decode, base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import CompactSegments, SigningInput, _parse_compact, _scan_compact, assemble_segments
from .ed25519 import _ed25519_verify, _import_public_key, sha256
from .error import InvalidError, Ok, Result, _fail, _unwrap, err
from .facts import BudgetWindowDecoded, BudgetWindowFacts
from .jcs import jcs_encode
from .json_alg import JInt, JObject, JString, Tagged, json_decode, str_utf8, utf8_str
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
BUDGET_WINDOW_TYP = "ba+budget-window"
BUDGET_WINDOW_PROFILE = "bap-budget-window/1"
VERSION = 1

_KID_CHARSET = re.compile(r"[A-Za-z0-9._~-]+")
_SIGNATURE_BYTES = 64
_SIGNATURE_SEGMENT_BYTES = len(_unwrap(base64url_encode(bytes(_SIGNATURE_BYTES))))
_STRINGS = ("jti", "iss", "aud", "budget", "unit")
_INTEGERS = ("allot", "seq", "window_start", "window_end", "iat", "nbf", "exp")
_PAYLOAD_KEYS = {"v", "grant_digest", *_STRINGS, *_INTEGERS}
_FACTS_FIELDS = {name.removeprefix("_") for name in BudgetWindowFacts.__slots__}


@dataclass(frozen=True)
class BudgetWindow:
    """Producer claims for a canonical signed budget-window attestation."""

    attestor_key_id: str
    jti: str
    iss: str
    aud: str
    budget: str
    grant_digest: bytes
    unit: str
    allot: int
    seq: int
    window_start: int
    window_end: int
    iat: int
    nbf: int
    exp: int


@dataclass(frozen=True)
class ExpectedBudgetWindow:
    """Already-trusted attestor and explicit identity, freshness and grant bindings."""

    attestor: HistoricalPublicKey
    issuer: str
    audience: str
    budget: str
    unit: str
    grant_digest: bytes
    min_seq: int
    max_age: int
    now: int
    bounds: Bounds


def _compact_bounds(value: Bounds | None) -> Bounds:
    b = _unwrap(coerce_bounds(value if value is not None else MAXIMUM_BOUNDS))
    if _unwrap(bounds_resolve(b, "decoded_segment_bytes")) < _SIGNATURE_BYTES:
        _fail("budget window: decoded signature bound")
    if _unwrap(bounds_resolve(b, "encoded_segment_bytes")) < _SIGNATURE_SEGMENT_BYTES:
        _fail("budget window: encoded signature bound")
    return b


def _kid(value: object, bounds: Bounds) -> str:
    if not isinstance(value, str) or not _is_well_formed(value):
        _fail("budget window: kid Unicode")
    assert isinstance(value, str)
    if not (1 <= len(_unwrap(str_utf8(value))) <= _unwrap(bounds_resolve(bounds, "kid_bytes"))):
        _fail("budget window: kid bytes")
    if _KID_CHARSET.fullmatch(value) is None:
        _fail("budget window: kid charset")
    return value


def _identifier(value: object, bounds: Bounds) -> str:
    if not isinstance(value, str) or not _is_well_formed(value) or not _is_string_or_uri(value):
        _fail("budget window: StringOrUri")
    assert isinstance(value, str)
    if not (
        1 <= len(_unwrap(str_utf8(value))) <= _unwrap(bounds_resolve(bounds, "identifier_bytes"))
    ):
        _fail("budget window: identifier bytes")
    return value


def _magnitude(value: object, bounds: Bounds) -> int:
    """Every magnitude is a non-negative integer no larger than the shared integer ceiling; a bool
    is never an integer (REQ-BW1-CLAIM-integers, REQ-BW1-BOUND-shared-magnitude)."""
    if not _is_int(value):
        _fail("budget window: integer")
    assert isinstance(value, int)
    if not 0 <= value <= _unwrap(bounds_resolve(bounds, "integer_magnitude")):
        _fail("budget window: magnitude")
    return value


def _digest(value: object) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        _fail("budget window: digest width")
    assert isinstance(value, bytes)
    return value


def _structure(values: dict[str, object], bounds: Bounds) -> None:
    _kid(values["attestor_key_id"], bounds)
    for key in _STRINGS:
        _identifier(values[key], bounds)
    _digest(values["grant_digest"])
    ints = {key: _magnitude(values[key], bounds) for key in _INTEGERS}
    if ints["seq"] < 1:
        _fail("budget window: seq")
    if not ints["window_start"] <= ints["nbf"] < ints["exp"] <= ints["window_end"]:
        _fail("budget window: window")
    if ints["iat"] > ints["nbf"]:
        _fail("budget window: iat")


def _preflight(compact: object, bounds: Bounds) -> None:
    if not isinstance(compact, bytes) or len(compact) == 0:
        _fail("budget window: compact bytes")
    assert isinstance(compact, bytes)
    if len(compact) > _unwrap(bounds_resolve(bounds, "anchor_bytes")):
        _fail("budget window: anchor_bytes")
    if len(compact) > _unwrap(bounds_resolve(bounds, "compact_bytes")):
        _fail("budget window: compact_bytes")
    segments = compact.split(b".")
    if len(segments) != 3 or any(len(segment) == 0 for segment in segments):
        _fail("budget window: compact shape")
    for segment in segments:
        if len(segment) > _unwrap(bounds_resolve(bounds, "encoded_segment_bytes")):
            _fail("budget window: encoded segment")
        if _project_base64url_decoded_size(len(segment)) > _unwrap(
            bounds_resolve(bounds, "decoded_segment_bytes")
        ):
            _fail("budget window: decoded segment")


def _header(segments: CompactSegments, bounds: Bounds) -> str:
    value = _unwrap(json_decode(segments.protected_bytes, bounds))
    if not isinstance(value, JObject) or set(value.v) != {"alg", "kid", "typ"}:
        _fail("budget window: header members")
    assert isinstance(value, JObject)
    alg, typ, kid = value.v.get("alg"), value.v.get("typ"), value.v.get("kid")
    if not isinstance(alg, JString) or _unwrap(utf8_str(alg.v)) != ALG:
        _fail("budget window: alg")
    if not isinstance(typ, JString) or _unwrap(utf8_str(typ.v)) != BUDGET_WINDOW_TYP:
        _fail("budget window: typ")
    if not isinstance(kid, JString):
        _fail("budget window: kid")
    assert isinstance(kid, JString)
    result = _kid(_unwrap(utf8_str(kid.v)), bounds)
    if not _bytes_equal(_unwrap(jcs_encode(value, bounds)), segments.protected_bytes):
        _fail("budget window: canonical header")
    return result


def _payload(segments: CompactSegments, kid: str, bounds: Bounds) -> dict[str, object]:
    value = _unwrap(json_decode(segments.payload_bytes, bounds))
    if not isinstance(value, JObject) or set(value.v) != _PAYLOAD_KEYS:
        _fail("budget window: payload members")
    assert isinstance(value, JObject)
    version = value.v.get("v")
    if not isinstance(version, JInt) or version.v != VERSION:
        _fail("budget window: version")
    claims: dict[str, object] = {"attestor_key_id": kid}
    for key in _STRINGS:
        item = value.v.get(key)
        if not isinstance(item, JString):
            _fail(f"budget window: {key} string")
        assert isinstance(item, JString)
        claims[key] = _unwrap(utf8_str(item.v))
    grant = value.v.get("grant_digest")
    if not isinstance(grant, JString):
        _fail("budget window: grant digest string")
    assert isinstance(grant, JString)
    claims["grant_digest"] = _digest(_unwrap(base64url_decode(grant.v)))
    for key in _INTEGERS:
        item = value.v.get(key)
        if not isinstance(item, JInt):
            _fail(f"budget window: {key} integer")
        assert isinstance(item, JInt)
        claims[key] = item.v
    _structure(claims, bounds)
    if not _bytes_equal(_unwrap(jcs_encode(value, bounds)), segments.payload_bytes):
        _fail("budget window: canonical payload")
    return claims


def _parse(compact: bytes, bounds: Bounds) -> tuple[CompactSegments, dict[str, object]]:
    _preflight(compact, bounds)
    segments = _parse_compact(compact, bounds)
    kid = _header(segments, bounds)
    return segments, _payload(segments, kid, bounds)


def _projected_compact_bounds(signing: SigningInput, bounds: Bounds) -> None:
    for segment in (signing.protected_segment, signing.payload_segment):
        if len(segment) > _unwrap(bounds_resolve(bounds, "encoded_segment_bytes")):
            _fail("budget window: projected segment")
        if _project_base64url_decoded_size(len(segment)) > _unwrap(
            bounds_resolve(bounds, "decoded_segment_bytes")
        ):
            _fail("budget window: projected decoded segment")
    projected = (
        len(signing.protected_segment)
        + 1
        + len(signing.payload_segment)
        + 1
        + _SIGNATURE_SEGMENT_BYTES
    )
    if projected > _unwrap(bounds_resolve(bounds, "compact_bytes")):
        _fail("budget window: projected compact")
    if projected > _unwrap(bounds_resolve(bounds, "anchor_bytes")):
        _fail("budget window: projected anchor")


@_closed_shape
def budget_window_signing_input(
    attestation: BudgetWindow, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Validate budget-window claims and return exact JWS signing input."""

    def body() -> SigningInput:
        b = _compact_bounds(bounds)
        values = {field.name: getattr(attestation, field.name) for field in fields(BudgetWindow)}
        _structure(values, b)
        header: dict[str, Tagged] = {
            "alg": JString(_unwrap(str_utf8(ALG))),
            "kid": JString(_unwrap(str_utf8(attestation.attestor_key_id))),
            "typ": JString(_unwrap(str_utf8(BUDGET_WINDOW_TYP))),
        }
        payload: dict[str, Tagged] = {"v": JInt(VERSION)}
        for name in _STRINGS:
            payload[name] = JString(_unwrap(str_utf8(getattr(attestation, name))))
        payload["grant_digest"] = JString(_unwrap(base64url_encode(attestation.grant_digest)))
        for name in _INTEGERS:
            payload[name] = JInt(getattr(attestation, name))
        signing = SigningInput(
            kind="budget_window",
            protected_segment=_unwrap(base64url_encode(_unwrap(jcs_encode(JObject(header), b)))),
            payload_segment=_unwrap(base64url_encode(_unwrap(jcs_encode(JObject(payload), b)))),
        )
        _projected_compact_bounds(signing, b)
        return signing

    return _trying(body)


@_closed_shape
def assemble_budget_window_compact(
    signing_input: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate a budget-window compact using a supplied signature."""

    def body() -> bytes:
        b = _compact_bounds(bounds)
        if signing_input.kind != "budget_window":
            _fail("budget window: signing kind")
        _projected_compact_bounds(signing_input, b)
        assembled = assemble_segments(signing_input, signature)
        if not isinstance(assembled, Ok):
            _fail("budget window: assembly")
        assert isinstance(assembled, Ok)
        _parse(assembled.value, b)
        return assembled.value

    return _trying(body)


@_closed_shape
def decode_budget_window(
    compact: bytes, bounds: Bounds | None = None
) -> Result[BudgetWindowDecoded]:
    """Parse budget-window claims without evaluating their signature or trust."""

    def body() -> BudgetWindowDecoded:
        _segments, claims = _parse(compact, _compact_bounds(bounds))
        return BudgetWindowDecoded(version=VERSION, **claims)  # type: ignore[arg-type]

    return _trying(body)


def _expected(expected: ExpectedBudgetWindow, bounds: Bounds) -> None:
    key = expected.attestor
    if not isinstance(key, HistoricalPublicKey):
        _fail("budget window: attestor")
    _kid(key.key_id, bounds)
    if not isinstance(key.public_key, bytes) or len(key.public_key) != 32:
        _fail("budget window: attestor key width")
    if not _is_int(key.valid_from) or abs(key.valid_from) > _unwrap(
        bounds_resolve(bounds, "integer_magnitude")
    ):
        _fail("budget window: attestor valid_from")
    if key.valid_before is not None and (
        not _is_int(key.valid_before)
        or abs(key.valid_before) > _unwrap(bounds_resolve(bounds, "integer_magnitude"))
        or key.valid_before <= key.valid_from
    ):
        _fail("budget window: attestor valid_before")
    for value in (expected.issuer, expected.audience, expected.budget, expected.unit):
        _identifier(value, bounds)
    _digest(expected.grant_digest)
    for magnitude in (expected.min_seq, expected.max_age, expected.now):
        _magnitude(magnitude, bounds)


@_closed_shape
def verify_budget_window(
    compact: bytes, expected: ExpectedBudgetWindow
) -> Result[BudgetWindowFacts]:
    """Signature and window only: no draw comparison, ledger, key selection, or decision."""

    def body() -> BudgetWindowFacts:
        if not isinstance(expected, ExpectedBudgetWindow):
            _fail("budget window: expected shape")
        b = _compact_bounds(expected.bounds)
        _expected(expected, b)
        segments, claims = _parse(compact, b)
        key = expected.attestor
        if claims["attestor_key_id"] != key.key_id:
            _fail("budget window: attestor key id")
        if (claims["iss"], claims["aud"], claims["budget"], claims["unit"]) != (
            expected.issuer,
            expected.audience,
            expected.budget,
            expected.unit,
        ):
            _fail("budget window: expected identities")
        grant = claims["grant_digest"]
        assert isinstance(grant, bytes)
        if not _bytes_equal(grant, expected.grant_digest):
            _fail("budget window: grant digest")
        iat, nbf, exp, seq = (claims[k] for k in ("iat", "nbf", "exp", "seq"))
        assert isinstance(iat, int) and isinstance(nbf, int) and isinstance(exp, int)
        assert isinstance(seq, int)
        if iat < key.valid_from or nbf < key.valid_from:
            _fail("budget window: key window start")
        if key.valid_before is not None and exp > key.valid_before:
            _fail("budget window: key window end")
        if not nbf <= expected.now < exp:
            _fail("budget window: current window")
        if expected.now - iat > expected.max_age:
            _fail("budget window: max age")
        if seq < expected.min_seq:
            _fail("budget window: sequence floor")
        fingerprint = _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(key.public_key))))
        public = _import_public_key(
            key.public_key, _unwrap(utf8_str(_unwrap(base64url_encode(fingerprint))))
        )
        if not _ed25519_verify(segments.signing_input, segments.signature, public):
            _fail("budget window: signature")
        return BudgetWindowFacts(
            version=VERSION,
            attestor_key_fingerprint=fingerprint,
            digest=_unwrap(sha256(compact)),
            **claims,  # type: ignore[arg-type]
        )

    return _trying(body)


def _valid_facts(facts: object, bounds: Bounds) -> bool:
    try:
        from ._inputs import _normalize_arg

        if type(facts) is not BudgetWindowFacts:
            return False
        facts = _normalize_arg(facts, BudgetWindowFacts)
        assert isinstance(facts, BudgetWindowFacts)
        if facts.version != VERSION:
            return False
        if facts.verification != "signature_and_window" or facts.trust != "not_evaluated":
            return False
        _digest(facts.digest)
        _digest(facts.attestor_key_fingerprint)
        values = {name: getattr(facts, name) for name in _FACTS_FIELDS}
        _structure(values, bounds)
        return True
    except InvalidError:
        return False


def allotment_headroom(facts: BudgetWindowFacts, draw: int) -> Result[int]:
    """``Ok(allot - draw)`` when ``facts`` are complete verified facts and ``draw`` is an integer
    with ``0 <= draw <= allot``; every other input is the single refusal ``Err`` (the reference's
    ``{:error, :exceeded}``). Not a decision: the host decides."""
    if _valid_facts(facts, MAXIMUM_BOUNDS) and _is_int(draw) and 0 <= draw <= facts.allot:
        return Ok(facts.allot - draw)
    return err()


@_closed_shape
def budget_window_grant_digest(compact: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """SHA-256 of the exact grant compact after framing validation only; equals the raw ``ath``
    of the grant's proofs in contract-majors 1, 2, and 3. Never parses the grant."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        _scan_compact(compact, b)
        return _unwrap(sha256(compact))

    return _trying(body)


@_closed_shape
def budget_window_digest(compact: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash the exact compact bytes after validating the budget-window structure."""

    def body() -> bytes:
        b = _compact_bounds(bounds)
        _parse(compact, b)
        return _unwrap(sha256(compact))

    return _trying(body)


def verify_budget_window_successor(
    previous: BudgetWindowFacts, following: BudgetWindowFacts, bounds: Bounds | None = None
) -> Result[None]:
    """Check sequence, lineage and window relationships between two facts values."""

    def body() -> None:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        if not (_valid_facts(previous, b) and _valid_facts(following, b)):
            _fail("budget window successor: facts")
        if (previous.iss, previous.budget, previous.unit) != (
            following.iss,
            following.budget,
            following.unit,
        ):
            _fail("budget window successor: lineage")
        if following.seq <= previous.seq:
            _fail("budget window successor: sequence")
        if following.iat < previous.iat:
            _fail("budget window successor: time")
        same = (following.window_start, following.window_end) == (
            previous.window_start,
            previous.window_end,
        )
        if not same and following.window_start < previous.window_end:
            _fail("budget window successor: window")

    return _trying(body)


def equivocation(a: BudgetWindowFacts, b: BudgetWindowFacts) -> bool:
    """True only for two complete facts of one lineage with the same ``seq`` and different digests."""
    return (
        _valid_facts(a, MAXIMUM_BOUNDS)
        and _valid_facts(b, MAXIMUM_BOUNDS)
        and a.iss == b.iss
        and a.budget == b.budget
        and a.seq == b.seq
        and not _bytes_equal(a.digest, b.digest)
    )
