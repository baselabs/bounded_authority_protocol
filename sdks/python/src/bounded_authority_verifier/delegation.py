"""Bounded holder delegation and root-signed withdrawal evidence; no operational authority."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TypeVar, cast

from . import content_assertion as content
from . import offline_grant, v2
from .base64url import base64url_decode, base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import CompactSegments, SigningInput, _parse_compact
from .ed25519 import _ed25519_verify, _import_public_key, _signature_gate, sha256
from .error import Ok, Result, _fail, _require, _unwrap
from .facts import EnvelopeFacts, GrantDecoded
from .jcs import jcs_encode
from .json_alg import JArray, JInt, JObject, JString, Tagged, json_decode
from .jwk import jwk_from_public_key, thumbprint_raw
from .v1 import HistoricalPublicKey

FORMAT = "io.bounded-authority/withdrawal-list"


@dataclass(frozen=True, repr=False)
class Grant:
    """Delegated grant producer input, including depth and optional offline limits."""

    parent_compact: bytes
    signer_public_key: bytes
    grant: v2.GrantProducer
    depth: int
    offline: offline_grant.Limits | None = None

    def __repr__(self) -> str:
        return "Grant(<redacted>)"


@dataclass(frozen=True, repr=False)
class DecodedGrant:
    """Unverified delegated claims with parent digest, signer key and depth."""

    grant: GrantDecoded
    parent_digest: bytes
    signer_public_key: bytes
    depth: int
    limits: offline_grant.Limits | None

    def __repr__(self) -> str:
        return "DecodedGrant(<redacted>)"


@dataclass(frozen=True, repr=False)
class Chain:
    """Raw delegated grants and the withdrawal assertion and content they bind."""

    grants: tuple[bytes, ...]
    withdrawal_assertion: bytes
    withdrawal_content: bytes

    def __repr__(self) -> str:
        return "Chain(<redacted>)"


@dataclass(frozen=True, repr=False)
class Expected:
    """Trusted root keys and explicit delegation depth, freshness and time limits."""

    root_keys: tuple[HistoricalPublicKey, ...]
    issuer: str
    audience: str
    max_depth: int
    max_withdrawal_age: int
    evaluation_time: int
    clock_skew: int
    bounds: Bounds | None

    def __repr__(self) -> str:
        return "Expected(<redacted>)"


@dataclass(frozen=True, repr=False)
class ExpectedLeaf:
    """Caller-selected request and proof context for the delegated leaf."""

    method: str
    target_uri: str
    invocation_id: str
    operation: str
    cast_arguments: Tagged
    proof_max_age: int
    nonce: v2.NonceNotRequired | v2.NonceRequired

    def __repr__(self) -> str:
        return "ExpectedLeaf(<redacted>)"


@dataclass(frozen=True, repr=False)
class ChainFacts:
    """Verified chain bindings with authorization left unevaluated."""

    version: int
    root_digest: bytes
    leaf_digest: bytes
    issuer: str
    root_key_fingerprint: bytes
    holder_thumbprint: bytes
    matched_audience: str
    depth: int
    withdrawal_digest: bytes
    withdrawal_issued_at: int
    offline_window_end: int | None
    authorization: str = "not_evaluated"
    offline_path: tuple[offline_grant.PathEntry, ...] | None = None

    def __repr__(self) -> str:
        return "ChainFacts(<redacted>)"


@dataclass(frozen=True, repr=False)
class EnvelopeFactsResult:
    """Chain and request-envelope facts; neither grants execution authority."""

    chain: ChainFacts
    envelope: EnvelopeFacts

    def __repr__(self) -> str:
        return "EnvelopeFacts(<redacted>)"


T = TypeVar("T")


def _claims(
    seg: CompactSegments, b: Bounds
) -> tuple[str, JObject, bytes, int, offline_grant.Limits | None, bytes]:
    h = v2._require_object_exact(
        _unwrap(json_decode(seg.protected_bytes, b)), ["alg", "jwk", "typ"], "header"
    )
    v2._require_string_lit(h, "alg", "EdDSA", "alg")
    v2._require_string_lit(h, "typ", "ba+cap-delegated", "typ")
    _require(_unwrap(jcs_encode(h, b)) == seg.protected_bytes)
    p = _unwrap(json_decode(seg.payload_bytes, b))
    _require(isinstance(p, JObject))
    p = cast(JObject, p)
    keys = [
        "aud",
        "cnf",
        "exp",
        "iat",
        "iss",
        "jti",
        "nbf",
        "operations",
        "v",
        "ba_dlg",
        "ba_depth",
    ] + (["ba_offline"] if "ba_offline" in p.v else [])
    p = v2._require_object_exact(p, keys, "payload")
    _require(_unwrap(jcs_encode(p, b)) == seg.payload_bytes)
    from .jwk import jwk_decode_public

    public_key = _unwrap(jwk_decode_public(_unwrap(jcs_encode(h.v["jwk"], b)), b))
    kid = _unwrap(
        base64url_encode(_unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(public_key)))))
    ).decode()
    parent = v2._require_b64url_n(p.v["ba_dlg"], "parent", 32)
    _require(parent != bytes(32))
    depth = v2._require_int(p.v["ba_depth"], "depth")
    _require(0 <= depth <= 16)
    ordinary = JObject(
        {k: v for k, v in p.v.items() if k not in ("ba_dlg", "ba_depth", "ba_offline")}
    )
    v2._validate_grant_payload(ordinary, b)
    limits = None
    if "ba_offline" in p.v:
        oh = JObject(
            {
                "alg": JString(b"EdDSA"),
                "kid": JString(kid.encode()),
                "typ": JString(b"ba+cap-offline"),
            }
        )
        op = JObject({**ordinary.v, "ba_offline": p.v["ba_offline"]})
        fake = _parse_compact(
            _unwrap(base64url_encode(_unwrap(jcs_encode(oh, b))))
            + b"."
            + _unwrap(base64url_encode(_unwrap(jcs_encode(op, b))))
            + b"."
            + _unwrap(base64url_encode(seg.signature)),
            b,
        )
        _, _, limits = offline_grant._claims(fake, b)
    return kid, ordinary, parent, depth, limits, public_key


@v2._closed_shape
def decode_grant(wire: bytes, bounds: Bounds | None = None) -> Result[DecodedGrant]:
    """Parse a delegated grant without trusting its signer or parent."""

    def body() -> DecodedGrant:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        seg = _parse_compact(wire, b)
        _, _, parent, depth, limits, public = _claims(seg, b)
        return DecodedGrant(
            v2._decode_grant_body(wire, b, "delegated"), parent, public, depth, limits
        )

    return v2._trying(body)


@v2._closed_shape
def grant_signing_input(g: Grant, bounds: Bounds | None = None) -> Result[SigningInput]:
    """Validate delegated grant claims and return their exact JWS signing input."""

    def body() -> SigningInput:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _parse_compact(g.parent_compact, b)
        _require(type(g.depth) is int and 0 <= g.depth <= 16)
        kid = _unwrap(
            base64url_encode(
                _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(g.signer_public_key))))
            )
        ).decode()
        producer = replace(g.grant, key_id=kid)
        source = (
            _unwrap(v2.grant_signing_input(producer, b))
            if g.offline is None
            else _unwrap(
                offline_grant.grant_signing_input(offline_grant.Grant(producer, g.offline), b)
            )
        )
        p = _unwrap(json_decode(_unwrap(base64url_decode(source.payload_segment)), b))
        _require(isinstance(p, JObject))
        p = cast(JObject, p)
        p = JObject(
            {
                **p.v,
                "ba_dlg": JString(_unwrap(base64url_encode(_unwrap(sha256(g.parent_compact))))),
                "ba_depth": JInt(g.depth),
            }
        )
        h = JObject(
            {
                "alg": JString(b"EdDSA"),
                "typ": JString(b"ba+cap-delegated"),
                "jwk": v2._jwk_to_tagged(_unwrap(jwk_from_public_key(g.signer_public_key))),
            }
        )
        hb, pb = _unwrap(jcs_encode(h, b)), _unwrap(jcs_encode(p, b))
        _unwrap(json_decode(hb, b))
        _unwrap(json_decode(pb, b))
        _require(
            len(hb) <= _unwrap(bounds_resolve(b, "decoded_segment_bytes"))
            and len(pb) <= _unwrap(bounds_resolve(b, "decoded_segment_bytes"))
        )
        hs, ps = (
            _unwrap(base64url_encode(_unwrap(jcs_encode(h, b)))),
            _unwrap(base64url_encode(_unwrap(jcs_encode(p, b)))),
        )
        _require(
            len(hs) + len(ps) + 88 <= _unwrap(bounds_resolve(b, "compact_bytes"))
            and max(len(hs), len(ps)) <= _unwrap(bounds_resolve(b, "encoded_segment_bytes"))
        )
        return SigningInput("delegated_grant", hs, ps)

    return v2._trying(body)


@v2._closed_shape
def assemble_compact(
    i: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate a delegated grant using caller-supplied signature bytes."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _require(i.kind == "delegated_grant")
        _require(_signature_gate(signature))
        wire = (
            i.protected_segment
            + b"."
            + i.payload_segment
            + b"."
            + _unwrap(base64url_encode(signature))
        )
        _unwrap(decode_grant(wire, b))
        return wire

    return v2._trying(body)


@v2._closed_shape
def withdrawal_content(
    root: bytes, withdrawn: tuple[bytes, ...], bounds: Bounds | None = None
) -> Result[bytes]:
    """Encode the closed withdrawal content for the specified delegated chain."""

    def body() -> bytes:
        b = _unwrap(coerce_bounds(bounds or MAXIMUM_BOUNDS))
        _require(
            isinstance(root, bytes)
            and len(root) == 32
            and isinstance(withdrawn, (tuple, list))
            and 32 * (1 + len(withdrawn)) <= _unwrap(bounds_resolve(b, "content_bytes"))
        )
        _require(all(isinstance(x, bytes) and len(x) == 32 for x in withdrawn))
        _require(all(a < b for a, b in zip(withdrawn, withdrawn[1:], strict=False)))
        return root + b"".join(withdrawn)

    return v2._trying(body)


def _signature(wire: bytes, key: bytes, b: Bounds) -> None:
    s = _parse_compact(wire, b)
    _require(
        _ed25519_verify(
            s.signing_input,
            s.signature,
            _import_public_key(
                key,
                _unwrap(
                    base64url_encode(_unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(key)))))
                ).decode(),
            ),
        )
    )


def _root(wire: bytes, b: Bounds) -> tuple[GrantDecoded, offline_grant.Limits | None]:
    normal = v2.decode_grant(wire, b)
    if isinstance(normal, Ok):
        return normal.value, None
    off = _unwrap(offline_grant.decode_grant(wire, b))
    return off.grant, off.limits


def _operations(wire: bytes, b: Bounds) -> dict[bytes, list[Tagged]]:
    p = cast(JObject, _unwrap(json_decode(_parse_compact(wire, b).payload_bytes, b)))
    ops = cast(JArray, p.v["operations"])
    result = {}
    for op in ops.v:
        op = cast(JObject, op)
        name = cast(JString, op.v["name"]).v
        selectors = cast(JArray, op.v["selectors"])
        result[name] = list(selectors.v)
    return result


@v2._closed_shape
def check_chain(chain: Chain, e: Expected) -> Result[ChainFacts]:
    """Verify delegation and withdrawal bindings under explicit trusted roots and limits."""

    def body() -> ChainFacts:
        from .budget_assertion import Expected as BudgetExpected
        from .budget_assertion import _expected, _key

        b = _unwrap(coerce_bounds(e.bounds or MAXIMUM_BOUNDS))
        _expected(BudgetExpected(e.root_keys, e.issuer, e.audience, 1, e.evaluation_time, b), b)
        _require(
            type(e.max_depth) is int
            and 1 <= e.max_depth <= 16
            and type(e.max_withdrawal_age) is int
            and 1 <= e.max_withdrawal_age <= _unwrap(bounds_resolve(b, "integer_magnitude"))
        )
        _require(
            type(e.clock_skew) is int
            and 0 <= e.clock_skew <= _unwrap(bounds_resolve(b, "clock_skew"))
        )
        _require(
            isinstance(chain.grants, (tuple, list)) and 1 <= len(chain.grants) - 1 <= e.max_depth
        )
        _require(
            all(
                isinstance(x, bytes) and len(x) <= _unwrap(bounds_resolve(b, "compact_bytes"))
                for x in chain.grants
            )
        )
        root = chain.grants[0]
        parent, limits = _root(root, b)
        path = (
            [offline_grant.PathEntry(_unwrap(sha256(root)), limits.count, limits.value)]
            if limits
            else []
        )
        rootkey = _key(e.root_keys, parent.key_id)
        _require(
            parent.issued_at >= rootkey.valid_from
            and (rootkey.valid_before is None or parent.issued_at < rootkey.valid_before)
        )
        ctx = v2.ExpectedGrant(e.issuer, parent.audiences[0], e.evaluation_time, e.clock_skew, b)
        trusted = v2.TrustedIssuer(rootkey.key_id, rootkey.public_key)
        _unwrap(
            v2.verify_grant(root, trusted, ctx)
            if limits is None
            else offline_grant.verify_grant(root, trusted, ctx)
        )
        fresh = min(e.max_withdrawal_age, limits.freshness) if limits else e.max_withdrawal_age
        parentwire = root
        depth = e.max_depth
        for wire in chain.grants[1:]:
            child = _unwrap(decode_grant(wire, b))
            g = child.grant
            _require(v2._bytes_equal(child.parent_digest, _unwrap(sha256(parentwire))))
            _require(
                v2._bytes_equal(
                    _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(child.signer_public_key)))),
                    parent.holder_thumbprint,
                )
            )
            _require(
                not any(v2._bytes_equal(child.signer_public_key, k.public_key) for k in e.root_keys)
            )
            _signature(wire, child.signer_public_key, b)
            _require(
                g.not_before >= parent.not_before
                and g.expires_at <= parent.expires_at
                and set(g.audiences) <= set(parent.audiences)
                and child.depth <= depth - 1
            )
            po, co = _operations(parentwire, b), _operations(wire, b)
            _require(
                all(
                    name in po
                    and all(any(required == child for child in selectors) for required in po[name])
                    for name, selectors in co.items()
                )
            )
            if child.limits:
                _require(limits is not None)
                if limits is None:
                    _fail()
                _require(
                    child.limits.count <= limits.count
                    and child.limits.value <= limits.value
                    and child.limits.window_end <= limits.window_end
                    and child.limits.freshness <= limits.freshness
                    and child.limits.currency == limits.currency
                )
                fresh = min(fresh, child.limits.freshness)
            if child.limits:
                path.append(
                    offline_grant.PathEntry(
                        _unwrap(sha256(wire)), child.limits.count, child.limits.value
                    )
                )
            parentwire, parent, limits, depth = wire, g, child.limits, child.depth
        _require(
            parent.issuer == e.issuer
            and e.audience in parent.audiences
            and parent.issued_at <= e.evaluation_time + e.clock_skew
            and parent.not_before <= e.evaluation_time + e.clock_skew
            and parent.expires_at > e.evaluation_time - e.clock_skew
        )
        raw = chain.withdrawal_content
        _require(isinstance(raw, bytes) and len(raw) >= 32 and len(raw) % 32 == 0)
        withdrawn = tuple(raw[i : i + 32] for i in range(32, len(raw), 32))
        _require(_unwrap(withdrawal_content(_unwrap(sha256(root)), withdrawn, b)) == raw)
        a = _unwrap(content.decode_assertion(chain.withdrawal_assertion, b))
        key = _key(e.root_keys, a.attestor_key_id)
        cd = _unwrap(content.content_digest(raw, b))
        _unwrap(
            content.verify_assertion(
                chain.withdrawal_assertion,
                content.ExpectedContentAssertion(
                    key,
                    e.issuer,
                    e.audience,
                    _unwrap(base64url_encode(_unwrap(sha256(root)))).decode(),
                    FORMAT,
                    _unwrap(sha256(FORMAT.encode())),
                    cd,
                    e.evaluation_time,
                    b,
                ),
            )
        )
        _require(
            e.evaluation_time - a.iat <= fresh
            and not any(_unwrap(sha256(g)) in withdrawn for g in chain.grants)
        )
        return ChainFacts(
            2,
            _unwrap(sha256(root)),
            _unwrap(sha256(chain.grants[-1])),
            e.issuer,
            _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(rootkey.public_key)))),
            parent.holder_thumbprint,
            e.audience,
            len(chain.grants) - 1,
            cd,
            a.iat,
            limits.window_end if limits else None,
            offline_path=tuple(path) if limits else None,
        )

    return v2._trying(body)


@v2._closed_shape
def check_envelope(
    chain: Chain, proof: bytes, e: Expected, leaf: ExpectedLeaf
) -> Result[EnvelopeFactsResult]:
    """Verify the delegated chain and the leaf request proof under explicit context."""

    def body() -> EnvelopeFactsResult:
        facts = _unwrap(check_chain(chain, e))
        g = _unwrap(decode_grant(chain.grants[-1], e.bounds))
        context = v2.ExpectedRequest(
            v2.TrustedIssuer(g.grant.key_id, g.signer_public_key),
            e.issuer,
            e.audience,
            leaf.method,
            leaf.target_uri,
            leaf.invocation_id,
            leaf.operation,
            leaf.cast_arguments,
            e.evaluation_time,
            e.clock_skew,
            leaf.proof_max_age,
            leaf.nonce,
            e.bounds,
        )
        envelope = cast(
            EnvelopeFacts,
            v2._check_envelope_body(chain.grants[-1], proof, context, "standard", "delegated"),
        )
        return EnvelopeFactsResult(facts, envelope)

    return v2._trying(body)
