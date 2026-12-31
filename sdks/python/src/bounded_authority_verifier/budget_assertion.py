"""Canonical root-signed ceilings and cumulative totals for one grant and audience."""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from . import budget_window as shared
from . import offline_grant, v2
from ._inputs import _normalize_arg
from .base64url import base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import CompactSegments, SigningInput, _parse_compact
from .ed25519 import (
    _ed25519_verify,
    _import_public_key,
    _signature_gate,
    acceptable_public_key,
    sha256,
)
from .error import InvalidError, Ok, Result, _require, _unwrap
from .facts import GrantDecoded
from .jcs import jcs_encode
from .json_alg import JInt, JObject, JString, json_decode
from .jwk import jwk_from_public_key, thumbprint_raw
from .v1 import HistoricalPublicKey


@dataclass(frozen=True, repr=False)
class Assertion:
    """Root-signed budget ceiling and cumulative spending claims for one grant."""

    key_id: str
    jti: str
    iss: str
    aud: str
    grant_digest: bytes
    currency: str
    cap: int
    spent: int
    seq: int
    window_start: int
    window_end: int
    iat: int

    def __repr__(self) -> str:
        return "Assertion(<redacted>)"


@dataclass(frozen=True, repr=False)
class Decoded(Assertion):
    """Parsed budget assertion claims whose signature and trust remain unevaluated."""

    verification: str = "not_evaluated"

    def __repr__(self) -> str:
        return "Decoded(<redacted>)"


@dataclass(frozen=True, repr=False)
class Expected:
    """Caller-selected root keys, identities, sequence floor and evaluation time."""

    root_keys: tuple[HistoricalPublicKey, ...]
    issuer: str
    audience: str
    min_seq: int
    now: int
    bounds: Bounds | None

    def __repr__(self) -> str:
        return "Expected(<redacted>)"


@dataclass(frozen=True, repr=False)
class Facts:
    """Verified assertion identifiers, sequence, times and digests; never spending authority."""

    version: int
    key_id: str
    key_fingerprint: bytes
    jti: str
    iss: str
    aud: str
    grant_digest: bytes
    seq: int
    window_start: int
    window_end: int
    iat: int
    digest: bytes
    verification: str = "signature_and_window"
    trust: str = "not_evaluated"

    def __repr__(self) -> str:
        return "Facts(<redacted>)"


@dataclass(frozen=True)
class Exceeded:
    """The single value-free refusal of headroom."""

    @property
    def is_ok(self) -> bool:
        """Whether the headroom check succeeded; always false for this refusal."""

        return False


_KEYS = [
    "aud",
    "cap",
    "cur",
    "digest",
    "iat",
    "iss",
    "jti",
    "seq",
    "spent",
    "v",
    "window_end",
    "window_start",
]


def _validate(a: Assertion, b: Bounds) -> None:
    shared._kid(a.key_id, b)
    for text in (a.jti, a.iss, a.aud):
        shared._identifier(text, b)
    shared._digest(a.grant_digest)
    _require(a.grant_digest != bytes(32))
    _require(
        isinstance(a.currency, str)
        and len(a.currency) == 3
        and all("A" <= c <= "Z" for c in a.currency)
    )
    for n in (a.cap, a.spent, a.seq, a.window_start, a.window_end, a.iat):
        shared._magnitude(n, b)
    _require(
        a.spent <= a.cap and a.seq >= 1 and a.window_start < a.window_end and a.iat < a.window_end
    )


def _parse(compact: bytes, b: Bounds) -> tuple[CompactSegments, Decoded]:
    _require(
        len(compact)
        <= min(
            _unwrap(bounds_resolve(b, "compact_bytes")), _unwrap(bounds_resolve(b, "anchor_bytes"))
        )
    )
    seg = _parse_compact(compact, b)
    h = v2._require_object_exact(
        _unwrap(json_decode(seg.protected_bytes, b)), ["alg", "kid", "typ"], "budget header"
    )
    p = v2._require_object_exact(
        _unwrap(json_decode(seg.payload_bytes, b)), _KEYS, "budget payload"
    )
    _require(
        _unwrap(jcs_encode(h, b)) == seg.protected_bytes
        and _unwrap(jcs_encode(p, b)) == seg.payload_bytes
    )
    v2._require_string_lit(h, "alg", "EdDSA", "algorithm")
    v2._require_string_lit(h, "typ", "ba+budget-assertion", "profile")
    _require(isinstance(p.v["v"], JInt) and p.v["v"].v == 2)
    a = Decoded(
        v2._require_kid(h, b),
        v2._require_string_or_uri(p.v["jti"], "jti", b),
        v2._require_string_or_uri(p.v["iss"], "iss", b),
        v2._require_string_or_uri(p.v["aud"], "aud", b),
        v2._require_b64url_n(p.v["digest"], "digest", 32),
        v2._require_string_or_uri(p.v["cur"], "cur", b),
        v2._require_int(p.v["cap"], "cap"),
        v2._require_int(p.v["spent"], "spent"),
        v2._require_int(p.v["seq"], "seq"),
        v2._require_int(p.v["window_start"], "window_start"),
        v2._require_int(p.v["window_end"], "window_end"),
        v2._require_int(p.v["iat"], "iat"),
    )
    _validate(a, b)
    return seg, a


def _expected(e: Expected, b: Bounds) -> None:
    shared._identifier(e.issuer, b)
    shared._identifier(e.audience, b)
    shared._magnitude(e.min_seq, b)
    _require(v2._is_int(e.now) and 1 <= len(e.root_keys) <= 16)
    _require(len({k.key_id for k in e.root_keys}) == len(e.root_keys))
    for k in e.root_keys:
        shared._kid(k.key_id, b)
        _require(isinstance(k.public_key, bytes) and acceptable_public_key(k.public_key))
        _require(
            v2._is_int(k.valid_from)
            and abs(k.valid_from) <= _unwrap(bounds_resolve(b, "integer_magnitude"))
        )
        _require(
            k.valid_before is None
            or (
                v2._is_int(k.valid_before)
                and k.valid_before > k.valid_from
                and abs(k.valid_before) <= _unwrap(bounds_resolve(b, "integer_magnitude"))
            )
        )


def _key(keys: tuple[HistoricalPublicKey, ...], kid: str) -> HistoricalPublicKey:
    result = next((k for k in keys if k.key_id == kid), None)
    _require(result is not None)
    return cast(HistoricalPublicKey, result)


def _signature(seg: CompactSegments, key: HistoricalPublicKey) -> None:
    fingerprint = _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(key.public_key))))
    _require(
        _ed25519_verify(
            seg.signing_input,
            seg.signature,
            _import_public_key(key.public_key, _unwrap(base64url_encode(fingerprint)).decode()),
        )
    )


def _root(compact: bytes, b: Bounds) -> GrantDecoded:
    decoded = v2.decode_grant(compact, b)
    if decoded.is_ok:
        return cast(Ok[GrantDecoded], decoded).value
    offline = offline_grant.decode_grant(compact, b)
    _require(offline.is_ok)
    return cast(Ok[offline_grant.DecodedGrant], offline).value.grant


@v2._closed_shape
def decode(compact: bytes, bounds: Bounds | None = None) -> Result[Decoded]:
    """Parse a canonical budget assertion without establishing trust."""

    return v2._trying(lambda: _parse(compact, _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS)))[1])


@v2._closed_shape
def verify(compact: bytes, grant_compact: bytes, expected: Expected) -> Result[Facts]:
    """Verify the assertion signature, grant binding and explicit window context."""

    def body() -> Facts:
        b = _unwrap(coerce_bounds(expected.bounds or MAXIMUM_BOUNDS))
        _expected(expected, b)
        seg, a = _parse(compact, b)
        grant = _root(grant_compact, b)
        _signature(_parse_compact(grant_compact, b), _key(expected.root_keys, grant.key_id))
        return _verify_bound(compact, grant_compact, grant, expected, b)

    return v2._trying(body)


def _verify_bound(
    compact: bytes, grant_compact: bytes, grant: GrantDecoded, expected: Expected, b: Bounds
) -> Facts:
    seg, a = _parse(compact, b)
    key = _key(expected.root_keys, a.key_id)
    _require(a.iat >= key.valid_from and (key.valid_before is None or a.iat < key.valid_before))
    _require(v2._bytes_equal(a.grant_digest, _unwrap(sha256(grant_compact))))
    _require(
        a.iss == expected.issuer == grant.issuer
        and a.aud == expected.audience
        and a.aud in grant.audiences
    )
    _require(
        a.window_end <= grant.expires_at
        and a.window_start <= expected.now < a.window_end
        and a.seq >= expected.min_seq
    )
    _signature(seg, key)
    return Facts(
        2,
        a.key_id,
        _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(key.public_key)))),
        a.jti,
        a.iss,
        a.aud,
        a.grant_digest,
        a.seq,
        a.window_start,
        a.window_end,
        a.iat,
        _unwrap(sha256(compact)),
    )


@v2._closed_shape
def signing_input(a: Assertion, bounds: Bounds | None = None) -> Result[SigningInput]:
    """Validate assertion claims and return the exact JWS bytes the caller signs."""

    def body() -> SigningInput:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _validate(a, b)
        h = JObject(
            {
                "alg": JString(b"EdDSA"),
                "kid": JString(a.key_id.encode()),
                "typ": JString(b"ba+budget-assertion"),
            }
        )
        p = JObject(
            {
                "v": JInt(2),
                "iss": JString(a.iss.encode()),
                "jti": JString(a.jti.encode()),
                "aud": JString(a.aud.encode()),
                "iat": JInt(a.iat),
                "seq": JInt(a.seq),
                "window_start": JInt(a.window_start),
                "window_end": JInt(a.window_end),
                "digest": JString(_unwrap(base64url_encode(a.grant_digest))),
                "cur": JString(a.currency.encode()),
                "cap": JInt(a.cap),
                "spent": JInt(a.spent),
            }
        )
        si = SigningInput(
            "budget_assertion",
            _unwrap(base64url_encode(_unwrap(jcs_encode(h, b)))),
            _unwrap(base64url_encode(_unwrap(jcs_encode(p, b)))),
        )
        shared._projected_compact_bounds(si, b)
        _unwrap(json_decode(_unwrap(jcs_encode(h, b)), b))
        _unwrap(json_decode(_unwrap(jcs_encode(p, b)), b))
        return si

    return v2._trying(body)


@v2._closed_shape
def assemble_compact(
    si: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Validate and assemble a budget assertion from signing input and signature bytes."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _require(si.kind == "budget_assertion" and _signature_gate(signature))
        wire = (
            si.protected_segment
            + b"."
            + si.payload_segment
            + b"."
            + _unwrap(base64url_encode(signature))
        )
        _parse(wire, b)
        return wire

    return v2._trying(body)


def headroom(compact: bytes, facts: Facts, amount: int) -> Ok[int] | Exceeded:
    """Check a compact assertion and its facts, returning remaining capacity or Exceeded."""

    try:
        compact = _normalize_arg(compact, bytes)
        facts = _normalize_arg(facts, Facts, native=True)
        amount = _normalize_arg(amount, int)
        b = MAXIMUM_BOUNDS
        _require(
            facts.version == 2
            and facts.verification == "signature_and_window"
            and facts.trust == "not_evaluated"
        )
        shared._kid(facts.key_id, b)
        for text in (facts.jti, facts.iss, facts.aud):
            shared._identifier(text, b)
        for digest in (facts.key_fingerprint, facts.grant_digest, facts.digest):
            shared._digest(digest)
            _require(digest != bytes(32))
        for n in (facts.seq, facts.window_start, facts.window_end, facts.iat):
            shared._magnitude(n, b)
        _require(
            facts.seq >= 1
            and facts.window_start < facts.window_end
            and facts.iat < facts.window_end
        )
        _require(
            isinstance(compact, bytes)
            and len(compact)
            <= min(
                _unwrap(bounds_resolve(b, "compact_bytes")),
                _unwrap(bounds_resolve(b, "anchor_bytes")),
            )
            and v2._bytes_equal(_unwrap(sha256(compact)), facts.digest)
            and v2._is_int(amount)
            and amount >= 0
        )
        _, a = _parse(compact, b)
        available = a.cap - a.spent
        _require(amount <= available)
        return Ok(available - amount)
    except InvalidError:
        return Exceeded()


@dataclass(frozen=True, repr=False)
class Link:
    """Raw parent and child assertion and grant bytes for a delegation link."""

    parent_assertion: bytes
    parent_grant: bytes
    child_assertion: bytes
    child_grant: bytes

    def __repr__(self) -> str:
        return "Link(<redacted>)"


@dataclass(frozen=True, repr=False)
class ExpectedLink:
    """Caller-selected roots and context for checking a delegated budget ceiling."""

    root_keys: tuple[HistoricalPublicKey, ...]
    issuer: str
    audience: str
    parent_min_seq: int
    child_min_seq: int
    now: int
    bounds: Bounds | None

    def __repr__(self) -> str:
        return "ExpectedLink(<redacted>)"


@v2._closed_shape
def verify_link(link: Link, e: ExpectedLink) -> Result[dict[str, Facts]]:
    """Verify both budgets and their delegation relationship without reserving capacity."""

    def body() -> dict[str, Facts]:
        from . import delegation

        b = _unwrap(coerce_bounds(e.bounds or MAXIMUM_BOUNDS))
        pe = Expected(e.root_keys, e.issuer, e.audience, e.parent_min_seq, e.now, b)
        ce = Expected(e.root_keys, e.issuer, e.audience, e.child_min_seq, e.now, b)
        _expected(pe, b)
        _expected(ce, b)
        _require(e.child_min_seq >= e.parent_min_seq)
        result = delegation.decode_grant(link.parent_grant, b)
        parent = result.value.grant if isinstance(result, Ok) else _root(link.parent_grant, b)
        child_result = delegation.decode_grant(link.child_grant, b)
        if not isinstance(child_result, Ok):
            _require(False)
            raise InvalidError()
        child = child_result.value
        _require(v2._bytes_equal(child.parent_digest, _unwrap(sha256(link.parent_grant))))
        pf = _verify_bound(link.parent_assertion, link.parent_grant, parent, pe, b)
        cf = _verify_bound(link.child_assertion, link.child_grant, child.grant, ce, b)
        _, pa = _parse(link.parent_assertion, b)
        _, ca = _parse(link.child_assertion, b)
        _require(
            ca.window_start >= pa.window_start
            and ca.window_end <= pa.window_end
            and ca.cap <= pa.cap
            and ca.cap - ca.spent <= pa.cap - pa.spent
            and ca.currency == pa.currency
        )
        return {"parent": pf, "child": cf}

    return v2._trying(body)
