"""Produce, decode, and verify standalone P-256 role attestations."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import v3
from .base64url import base64url_encode
from .bounds import Bounds, bounds_resolve
from .compact import SigningInput as _SigningInput
from .error import Result, _fail, _unwrap
from .facts import AttestationDecoded as _AttestationDecoded
from .facts import AttestationFacts as _AttestationFacts
from .json_alg import JString, str_utf8
from .role_attestation import (
    _SIGNATURE_SEGMENT_BYTES,
    _attestation_signing_input_body,
    _closed_shape,
    _coerce_attestation_bounds,
    _decode_attestation_parts,
    _require_kid_value,
    _RoleProfile,
    _trying,
)
from .role_attestation import AttestationProducer as _AttestationProducer
from .v3 import HistoricalPublicKey as TrustedAttestor

__all__ = [
    "AttestationDecoded",
    "AttestationFacts",
    "AttestationProducer",
    "ExpectedAttestation",
    "SigningInput",
    "TrustedAttestor",
    "assemble_compact",
    "attestation_signing_input",
    "decode_attestation",
    "verify_attestation",
]

_PROFILE = _RoleProfile(
    "ES256",
    "ba+role-attestation-es256",
    "role_attestation_es256",
    v3.PUBLIC_KEY_BYTES,
    v3._validated_public_key,
)


@dataclass(frozen=True)
class AttestationProducer(_AttestationProducer):
    """Unsigned role claims with a raw, uncompressed P-256 subject public key."""


@dataclass(frozen=True)
class ExpectedAttestation:
    """The trusted attestor, exact subject binding, and time supplied for verification."""

    attestor: TrustedAttestor
    subject_key_id: str
    subject_public_key: bytes
    now: int
    bounds: Bounds | None = None


@dataclass(frozen=True)
class SigningInput(_SigningInput):
    """The two canonical segments and the exact message the signer receives."""

    message: bytes


@dataclass(frozen=True, repr=False)
class AttestationDecoded(_AttestationDecoded):
    """P-256 role claims with verification unevaluated."""

    version: int = field(init=False, default=1)

    @property
    def key_id(self) -> str:
        """The subject key ID carried by the payload."""
        return self.subject_key_id

    def __repr__(self) -> str:
        return "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>"

    __str__ = __repr__


class AttestationFacts(_AttestationFacts):
    """The P-256 role binding established by signature and window checks."""

    __slots__ = ()

    @property
    def version(self) -> int:
        """The profile version."""
        return 1

    def __repr__(self) -> str:
        return "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>"

    __str__ = __repr__


@_closed_shape
def attestation_signing_input(
    attestation: AttestationProducer,
    bounds: Bounds | None = None,
) -> Result[SigningInput]:
    """Validate unsigned role claims and return the canonical ES256 signing input."""

    def produce() -> SigningInput:
        pair = _attestation_signing_input_body(attestation, bounds, _PROFILE)
        message = pair.protected_segment + b"." + pair.payload_segment
        return SigningInput(pair.kind, pair.protected_segment, pair.payload_segment, message)

    return _trying(produce)


@_closed_shape
def assemble_compact(
    signing_input: SigningInput,
    signature: bytes,
    bounds: Bounds | None = None,
) -> Result[bytes]:
    """Assemble a compact from exact signing bytes and a canonical raw ES256 signature."""

    def assemble() -> bytes:
        b = _coerce_attestation_bounds(bounds)
        if signing_input.kind != _PROFILE.kind or not v3._canonical_signature(signature):
            _fail()
        protected, payload = signing_input.protected_segment, signing_input.payload_segment
        segment_limit = _unwrap(bounds_resolve(b, "encoded_segment_bytes"))
        compact_limit = min(
            _unwrap(bounds_resolve(b, key)) for key in ("anchor_bytes", "compact_bytes")
        )
        if max(len(protected), len(payload)) > segment_limit:
            _fail()
        if len(protected) + len(payload) + _SIGNATURE_SEGMENT_BYTES + 2 > compact_limit:
            _fail()
        message = protected + b"." + payload
        if signing_input.message != message:
            _fail()
        compact = message + b"." + _unwrap(base64url_encode(signature))
        _decode_attestation_parts(compact, b, _PROFILE)
        return compact

    return _trying(assemble)


@_closed_shape
def decode_attestation(compact: bytes, bounds: Bounds | None = None) -> Result[AttestationDecoded]:
    """Decode a canonical P-256 role attestation without verifying its signature."""

    def decode() -> AttestationDecoded:
        _, decoded = _decode_attestation_parts(
            compact, _coerce_attestation_bounds(bounds), _PROFILE
        )
        return AttestationDecoded(
            decoded.attestor_key_id,
            decoded.jti,
            decoded.subject_key_id,
            decoded.public_key,
            decoded.role,
            decoded.nbf,
            decoded.exp,
        )

    return _trying(decode)


@_closed_shape
def verify_attestation(compact: bytes, expected: ExpectedAttestation) -> Result[AttestationFacts]:
    """Verify a P-256 role binding against the supplied attestor, subject, and time."""

    def verify() -> AttestationFacts:
        b = _coerce_attestation_bounds(expected.bounds)
        attestor = expected.attestor
        for key_id in (attestor.key_id, expected.subject_key_id):
            _require_kid_value(JString(_unwrap(str_utf8(key_id))), "kid", "verification", b)
        magnitude = _unwrap(bounds_resolve(b, "integer_magnitude"))
        end = attestor.valid_before
        if abs(expected.now) > magnitude or abs(attestor.valid_from) > magnitude:
            _fail()
        if end is not None and (abs(end) > magnitude or end <= attestor.valid_from):
            _fail()
        attestor_fingerprint = _unwrap(v3.public_key_thumbprint_raw(attestor.public_key))
        subject_fingerprint = _unwrap(v3.public_key_thumbprint_raw(expected.subject_public_key))
        segments, claims = _decode_attestation_parts(compact, b, _PROFILE)
        if (
            claims.attestor_key_id != attestor.key_id
            or claims.subject_key_id != expected.subject_key_id
        ):
            _fail()
        if claims.public_key != expected.subject_public_key:
            _fail()
        if (
            attestor.key_id == expected.subject_key_id
            or attestor_fingerprint == subject_fingerprint
        ):
            _fail()
        if claims.nbf < attestor.valid_from or (end is not None and claims.exp > end):
            _fail()
        if not claims.nbf <= expected.now < claims.exp:
            _fail()
        try:
            key = v3._import_public_key(attestor.public_key)
            verified = v3._es256_verify(segments.signing_input, segments.signature, key)
        except Exception:
            _fail()
        if not verified:
            _fail()
        return AttestationFacts(
            attestor.key_id,
            attestor_fingerprint,
            claims.subject_key_id,
            subject_fingerprint,
            claims.role,
            claims.jti,
            claims.nbf,
            claims.exp,
        )

    return _trying(verify)
