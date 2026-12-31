"""Red-capable guards for the signed-response security boundary.

Each case compiles one changed module in memory and requires the certified corpus to detect the
change: at least one corpus verdict must flip. The working tree is never modified.
"""

from __future__ import annotations

import base64
import json
import sys
import types
from pathlib import Path

import pytest

import bounded_authority_verifier.signed_response as signed_response
from bounded_authority_verifier import HistoricalPublicKey, bounds_new
from bounded_authority_verifier.error import InvalidError, _unwrap
from corpus_support import ROOT as CORPUS_ROOT

_PROFILES = CORPUS_ROOT / "attestation-profiles"


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _mutant(
    original: types.ModuleType, name: str, needle: str, replacement: str
) -> types.ModuleType:
    path = Path(str(original.__file__))
    source = path.read_text()
    assert source.count(needle) == 1, f"{name}: mutation target must occur exactly once"
    module_name = f"bounded_authority_verifier._mutant_{name.replace('-', '_')}"
    module = types.ModuleType(module_name)
    module.__file__ = str(path)
    module.__package__ = "bounded_authority_verifier"
    sys.modules[module_name] = module
    exec(compile(source.replace(needle, replacement, 1), f"<{name}>", "exec"), module.__dict__)
    return module


def _sr_verdicts(module: types.ModuleType) -> list[bool]:
    root = _PROFILES / "signed-response-http/v1"
    profile = json.loads((root / "profile.json").read_text())
    content_default = (root / profile["content"]["path"]).read_bytes()
    out: list[bool] = []
    for name in (
        "response-structure-cases.json",
        "response-claim-cases.json",
        "response-verification-cases.json",
        "response-bound-cases.json",
    ):
        for case in json.loads((root / name).read_text()):
            try:
                bounds = _unwrap(bounds_new(case.get("bounds", {})))
            except InvalidError:
                continue
            overrides = case.get("expected_overrides", {})
            values = {**profile["expected"], **overrides}
            key = profile["responders"][case.get("responder", "primary")]
            before = overrides.get("responder_valid_before", key["valid_before"])
            expected = module.ExpectedSignedResponse(
                responder=HistoricalPublicKey(
                    overrides.get("responder_key_id", key["key_id"]),
                    _b64(overrides.get("responder_public_key", key["public_key"])),
                    overrides.get("responder_valid_from", key["valid_from"]),
                    None if before == "unbounded" else before,
                ),
                issuer=values["issuer"],
                audience=values["audience"],
                request_digest=_b64(values["request_digest"]),
                status=values["status"],
                content=_b64(overrides["content_base64url"])
                if "content_base64url" in overrides
                else content_default,
                context_digest=_b64(values["context_digest"]),
                bounds=bounds,
            )
            compact = case["compact"].encode()
            out.append(module.decode_response(compact, bounds).is_ok)
            out.append(module.verify_response(compact, expected).is_ok)
    return out


SIGNED_RESPONSE_MUTATIONS = [
    ("sr-signature", "if not _ed25519_verify(", "if False and not _ed25519_verify("),
    ("sr-key-id", "if kid != responder.key_id:", "if False:"),
    ("sr-identities", "if (iss, aud) != (expected.issuer, expected.audience):", "if False:"),
    ("sr-status", "if status.v != expected.status:", "if False:"),
    ("sr-request", "if not _bytes_equal(request, expected.request_digest):", "if False:"),
    ("sr-context", "if not _bytes_equal(context, expected.context_digest):", "if False:"),
    ("sr-body", "if not _bytes_equal(asserted_body, _body_digest(expected.content)):", "if False:"),
    (
        "sr-body-domain",
        'BODY_PREFIX = b"BAP1-RESPONSE-BODY\\x00"',
        'BODY_PREFIX = b"BAP1-RESPONSE-BODY"',
    ),
    ("sr-zero-digest", "    if _bytes_equal(raw, ZERO_DIGEST):\n", "    if False:\n"),
    ("sr-containment-lower", "if iat < responder.valid_from:", "if False:"),
    (
        "sr-containment-upper",
        "if responder.valid_before is not None and iat >= responder.valid_before:",
        "if False:",
    ),
    ("sr-status-range", "if not 200 <= value <= 599:", "if False:"),
    ("sr-provenance-count", "if len(items) > PROVENANCE_TOKENS:", "if False:"),
    ("sr-provenance-unique", "if len(set(accepted)) != len(accepted):", "if False:"),
    (
        "sr-canonical",
        "if not _bytes_equal(_unwrap(jcs_encode(value, bounds)), segments.payload_bytes):",
        "if False:",
    ),
    (
        "sr-content-bound",
        'if len(value) > _unwrap(bounds_resolve(bounds, "response_body_bytes")):',
        "if False:",
    ),
]


def test_unmutated_control_matches_the_installed_module() -> None:
    control = _mutant(signed_response, "sr-control", "VERSION = 1\n", "VERSION = 1\n")
    assert _sr_verdicts(control) == _sr_verdicts(signed_response)


@pytest.mark.parametrize(("name", "needle", "replacement"), SIGNED_RESPONSE_MUTATIONS)
def test_signed_response_mutant_is_killed(name: str, needle: str, replacement: str) -> None:
    assert _sr_verdicts(_mutant(signed_response, name, needle, replacement)) != _sr_verdicts(
        signed_response
    )
