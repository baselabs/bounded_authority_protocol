"""Canonical major-2 offline grants; verified ceilings never grant operational authority."""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from . import v2
from .base64url import base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import CompactSegments, SigningInput, _parse_compact
from .ed25519 import _signature_gate, sha256
from .error import Result, _require, _unwrap
from .facts import EnvelopeFacts, GrantDecoded, GrantFacts, KeyLocator
from .jcs import jcs_encode
from .json_alg import JInt, JObject, JString, json_decode


@dataclass(frozen=True, repr=False)
class Limits:
    """Signed count, currency, value, window and freshness ceilings for an offline grant."""

    count: int
    currency: str
    value: int
    window_end: int
    freshness: int

    def __repr__(self) -> str:
        return "Limits(<redacted>)"


@dataclass(frozen=True, repr=False)
class PathEntry:
    """Grant digest and cumulative count and value limits for one offline path entry."""

    digest: bytes
    count: int
    value: int

    def __repr__(self) -> str:
        return "PathEntry(<redacted>)"


@dataclass(frozen=True, repr=False)
class Grant:
    """Major-2 grant producer input with the closed offline limit extension."""

    grant: v2.GrantProducer
    limits: Limits

    def __repr__(self) -> str:
        return "Grant(<redacted>)"


@dataclass(frozen=True, repr=False)
class DecodedGrant:
    """Unverified major-2 grant claims and their offline limits."""

    grant: GrantDecoded
    limits: Limits

    def __repr__(self) -> str:
        return "DecodedGrant(<redacted>)"


@dataclass(frozen=True, repr=False)
class Facts:
    """Verified grant facts and an offline window end; no operational authorization."""

    grant: GrantFacts
    window_end: int

    def __repr__(self) -> str:
        return "Facts(<redacted>)"


@dataclass(frozen=True, repr=False)
class EnvelopeFactsResult:
    """Verified request facts, offline window and path limits; no replay reservation."""

    envelope: EnvelopeFacts
    window_end: int
    offline_path: tuple[PathEntry, ...]

    def __repr__(self) -> str:
        return "EnvelopeFacts(<redacted>)"


def _claims(seg: CompactSegments, bounds: Bounds) -> tuple[str, JObject, Limits]:
    h = v2._require_object_exact(
        _unwrap(json_decode(seg.protected_bytes, bounds)), ["alg", "kid", "typ"], "offline header"
    )
    v2._require_string_lit(h, "alg", "EdDSA", "algorithm")
    v2._require_string_lit(h, "typ", "ba+cap-offline", "profile")
    _require(_unwrap(jcs_encode(h, bounds)) == seg.protected_bytes)
    p = v2._require_object_exact(
        _unwrap(json_decode(seg.payload_bytes, bounds)),
        ["aud", "cnf", "exp", "iat", "iss", "jti", "nbf", "operations", "v", "ba_offline"],
        "offline grant",
    )
    _require(_unwrap(jcs_encode(p, bounds)) == seg.payload_bytes)
    o = v2._require_object_exact(
        p.v["ba_offline"], ["cnt", "cur", "fresh", "max", "win"], "offline limits"
    )
    count = v2._require_int(o.v["cnt"], "cnt")
    value = v2._require_int(o.v["max"], "max")
    fresh = v2._require_int(o.v["fresh"], "fresh")
    win = v2._require_int(o.v["win"], "win")
    cur = o.v["cur"]
    _require(isinstance(cur, JString) and len(cur.v) == 3 and all(65 <= c <= 90 for c in cur.v))
    currency = cast(JString, cur).v.decode("ascii")
    magnitude = _unwrap(bounds_resolve(bounds, "integer_magnitude"))
    _require(all(1 <= n <= magnitude for n in (count, value, fresh)))
    _require(v2._require_int(p.v["iat"], "iat") < win <= v2._require_int(p.v["exp"], "exp"))
    standard = JObject({k: v for k, v in p.v.items() if k != "ba_offline"})
    v2._validate_grant_payload(standard, bounds)
    _require(value * count * len(v2._extract_audience(p.v["aud"], bounds)) <= 9223372036854775807)
    return v2._require_kid(h, bounds), standard, Limits(count, currency, value, win, fresh)


@v2._closed_shape
def decode_grant(compact: bytes, bounds: Bounds | None = None) -> Result[DecodedGrant]:
    """Parse the closed offline grant profile without establishing trust."""

    def body() -> DecodedGrant:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _, _, limits = _claims(_parse_compact(compact, b), b)
        return DecodedGrant(v2._decode_grant_body(compact, b, "offline"), limits)

    return v2._trying(body)


@v2._closed_shape
def verify_grant(
    compact: bytes, trusted: v2.TrustedIssuer, expected: v2.ExpectedGrant
) -> Result[Facts]:
    """Verify an offline grant against an already-trusted issuer and explicit context."""

    def body() -> Facts:
        b = _unwrap(coerce_bounds(expected.bounds or MAXIMUM_BOUNDS))
        _, _, limits = _claims(_parse_compact(compact, b), b)
        return Facts(
            v2._verify_grant_body(compact, trusted, expected, "offline"), limits.window_end
        )

    return v2._trying(body)


@v2._closed_shape
def untrusted_key_locator(compact: bytes, bounds: Bounds | None = None) -> Result[KeyLocator]:
    """Extract an untrusted issuer key identifier without selecting a trusted key."""

    def body() -> KeyLocator:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        kid, _, _ = _claims(_parse_compact(compact, b), b)
        return KeyLocator(kid)

    return v2._trying(body)


@v2._closed_shape
def check_envelope(
    grant_compact: bytes, proof_compact: bytes, expected: v2.ExpectedRequest
) -> Result[EnvelopeFactsResult]:
    """Verify the request proof and offline path against explicit grant and time context."""

    def body() -> EnvelopeFactsResult:
        b = _unwrap(coerce_bounds(expected.bounds or MAXIMUM_BOUNDS))
        _, _, limits = _claims(_parse_compact(grant_compact, b), b)
        facts = cast(
            EnvelopeFacts,
            v2._check_envelope_body(grant_compact, proof_compact, expected, "standard", "offline"),
        )
        return EnvelopeFactsResult(
            facts,
            limits.window_end,
            (PathEntry(_unwrap(sha256(grant_compact)), limits.count, limits.value),),
        )

    return v2._trying(body)


@v2._closed_shape
def grant_signing_input(grant: Grant, bounds: Bounds | None = None) -> Result[SigningInput]:
    """Validate offline grant claims and return exact JWS signing input."""

    def body() -> SigningInput:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        input_ = v2._grant_signing_input_body(grant.grant, b)
        from .base64url import base64url_decode

        h = cast(
            JObject, _unwrap(json_decode(_unwrap(base64url_decode(input_.protected_segment)), b))
        )
        p = cast(
            JObject, _unwrap(json_decode(_unwrap(base64url_decode(input_.payload_segment)), b))
        )
        h = JObject({**h.v, "typ": JString(b"ba+cap-offline")})
        ceilings = grant.limits
        _require(
            all(
                v2._is_int(n)
                for n in (ceilings.count, ceilings.value, ceilings.freshness, ceilings.window_end)
            )
        )
        _require(isinstance(ceilings.currency, str))
        o = JObject(
            {
                "cnt": JInt(ceilings.count),
                "max": JInt(ceilings.value),
                "fresh": JInt(ceilings.freshness),
                "win": JInt(ceilings.window_end),
                "cur": JString(ceilings.currency.encode()),
            }
        )
        p = JObject({**p.v, "ba_offline": o})
        hb, pb = _unwrap(jcs_encode(h, b)), _unwrap(jcs_encode(p, b))
        # Validate the same claim rules before returning producer bytes.
        _claims(CompactSegments(b"", b"", b"", hb, pb, b""), b)
        hs, ps = _unwrap(base64url_encode(hb)), _unwrap(base64url_encode(pb))
        _require(
            len(hb) <= _unwrap(bounds_resolve(b, "decoded_segment_bytes"))
            and len(pb) <= _unwrap(bounds_resolve(b, "decoded_segment_bytes"))
        )
        _require(max(len(hs), len(ps)) <= _unwrap(bounds_resolve(b, "encoded_segment_bytes")))
        _require(len(hs) + len(ps) + 88 <= _unwrap(bounds_resolve(b, "compact_bytes")))
        return SigningInput("offline_grant", hs, ps)

    return v2._trying(body)


@v2._closed_shape
def assemble_compact(
    input_: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate an offline grant from supplied signing input and signature."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _require(input_.kind == "offline_grant" and _signature_gate(signature))
        compact = (
            input_.protected_segment
            + b"."
            + input_.payload_segment
            + b"."
            + _unwrap(base64url_encode(signature))
        )
        _claims(_parse_compact(compact, b), b)
        return compact

    return v2._trying(body)
