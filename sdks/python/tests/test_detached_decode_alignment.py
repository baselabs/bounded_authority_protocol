"""Decoded artifact fields retain the signed holder and optional challenge."""

import pytest

from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier import jwk_from_public_key, thumbprint_raw
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import public, signed, unwrap


@pytest.mark.parametrize("nonce", [None, "challenge"])
def test_artifact_decoder_exposes_aligned_fields(nonce):
    _, wire, _, proof, holder = signed(nonce=nonce)
    decoded = unwrap(artifact.decode_proof(wire))
    names = {name.removeprefix("_") for name in type(decoded).__slots__}
    assert names == {
        "version",
        "proof_id",
        "proof_issued_at",
        "nonce",
        "holder_public_key",
        "holder_thumbprint",
        "invocation_id",
        "operation",
        "grant_hash",
        "request_hash",
        "artifact_digest",
        "artifact_format",
        "verification",
    }
    assert decoded.nonce == nonce
    same_key = decoded.holder_public_key == public(holder)
    assert same_key, "decoded holder key differs"
    same_thumbprint = decoded.holder_thumbprint == _unwrap(
        thumbprint_raw(_unwrap(jwk_from_public_key(public(holder))))
    )
    assert same_thumbprint, "decoded holder thumbprint differs"
    assert decoded.proof_issued_at == proof.issued_at
    assert decoded.verification == "not_evaluated"
