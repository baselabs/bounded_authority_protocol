#!/usr/bin/env python3
"""Build the language-neutral ``bap-signed-response/http/1`` corpus.

This generator is independent of every verifier implementation. It derives bytes from the
normative specification, uses real ephemeral Ed25519/ECDSA keys, and serializes public material
only. Private keys remain in process memory and are never written.

Every case carries ``expected.body_hashes``: the number of body-domain hashes a conforming
verifier performs for ``verify_response`` on that case (one for an accepted response and for a
response refused only by its body digest, zero for every other refusal). Run with
``uv run --with cryptography python3 scripts/build_signed_response_corpus.py``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "priv/conformance/attestation-profiles/signed-response-http/v1"
PROFILE = "bap-signed-response/http/1"
TYP = "ba+signed-response"
REVISION = 1
ZERO = bytes(32)
BODY_DOMAIN = b"BAP1-RESPONSE-BODY\x00"
MAGNITUDE = 9_007_199_254_740_991
RESPONSE_BODY_BYTES = 16_777_216
STRUCTURE_FILE_CLASSES = {"valid", "invalid_header", "invalid_encoding"}
CLAIM_FILE_CLASSES = {"invalid_claim"}
VERIFICATION_FILE_CLASSES = {
    "invalid_context",
    "invalid_body",
    "invalid_time",
    "invalid_signature",
    "tamper_meaningful_byte",
    "invalid_algorithm",
    "invalid_bounds",
    "cross_profile",
}
BOUND_FILE_CLASSES = {"valid_bound", "maximum_plus_one"}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )


def json_file(path: Path, value: object) -> None:
    path.write_bytes(canonical(value) + b"\n")


def raw_public(private: ed25519.Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def body_digest(content: bytes) -> bytes:
    return hashlib.sha256(BODY_DOMAIN + content).digest()


def compact_from_bytes(header_bytes: bytes, payload_bytes: bytes, signer) -> str:
    signing = b64(header_bytes) + "." + b64(payload_bytes)
    return signing + "." + b64(signer.sign(signing.encode("ascii")))


def compact(header: dict[str, object], payload: dict[str, object], signer) -> str:
    return compact_from_bytes(canonical(header), canonical(payload), signer)


def decoded_segment(compact_value: str, index: int) -> bytes:
    segment = compact_value.split(".")[index]
    return base64.urlsafe_b64decode(segment + "==")


def tamper_signature(compact_value: str) -> str:
    protected, payload, signature = compact_value.split(".")
    raw = bytearray(base64.urlsafe_b64decode(signature + "=="))
    raw[len(raw) // 2] ^= 1
    return ".".join((protected, payload, b64(bytes(raw))))


def resign_with_signature_width(compact_value: str, width: int) -> str:
    protected, payload, _signature = compact_value.split(".")
    return ".".join((protected, payload, b64(b"s" * width)))


def valid_legacy_compact(major: int) -> str:
    base = ROOT / f"priv/conformance/v{major}/corpus/cases"
    for path in sorted(base.rglob("*.json")):
        value = json.loads(path.read_text())
        for case in value.get("cases", []):
            if (
                case.get("surface") == "verify_grant"
                and case.get("expected", {}).get("verdict") == "valid"
            ):
                return case["input"]["compact"]
    raise RuntimeError(f"no valid v{major} grant compact found")


def generated_content(length: int) -> bytes:
    pattern = bytes(range(251))
    return (pattern * (length // 251 + 1))[:length]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    privates = {
        name: ed25519.Ed25519PrivateKey.generate()
        for name in ("primary", "rotated", "other", "uri_check")
    }
    publics = {name: raw_public(private) for name, private in privates.items()}
    window = {"valid_from": 1_735_689_000, "valid_before": 1_735_694_000}
    maximal_kid = "k" * 128
    responders: dict[str, dict[str, object]] = {
        "primary": {"key_id": "responder-sr-1", "public_key": b64(publics["primary"]), **window},
        "rotated": {
            "key_id": "responder-sr-2",
            "public_key": b64(publics["rotated"]),
            "valid_from": 1_735_693_000,
            "valid_before": 1_735_698_000,
        },
        "other": {"key_id": "responder-sr-other", "public_key": b64(publics["other"]), **window},
        "unbounded": {
            "key_id": "responder-sr-unbounded",
            "public_key": b64(publics["primary"]),
            "valid_from": 1_735_689_000,
            "valid_before": "unbounded",
        },
        "negative": {
            "key_id": "responder-sr-negative",
            "public_key": b64(publics["primary"]),
            "valid_from": -2_000,
            "valid_before": -1_000,
        },
        "maximal": {
            "key_id": maximal_kid,
            "public_key": b64(publics["primary"]),
            "valid_from": -MAGNITUDE,
            "valid_before": -MAGNITUDE + 1,
        },
        "uri_check": {
            "key_id": "responder-sr-uri-check",
            "public_key": b64(publics["uri_check"]),
            **window,
        },
    }

    content_base = b'{"ok":true,"result":"urn:example:result:1"}'
    (OUT / "content-base.raw").write_bytes(content_base)
    base_body_digest = body_digest(content_base)
    request_digest = hashlib.sha256(b"urn:example:request:1").digest()
    context_digest = hashlib.sha256(b"urn:example:context:1").digest()
    provenance = [
        "build=urn:example:build:1",
        "contract=1",
        "index=" + hashlib.sha256(b"urn:example:index:1").hexdigest(),
        "projection=" + hashlib.sha256(b"urn:example:projection:1").hexdigest(),
    ]

    expected = {
        "issuer": "urn:example:responder:1",
        "audience": "urn:example:requester:1",
        "status": 200,
        "request_digest": b64(request_digest),
        "context_digest": b64(context_digest),
    }
    profile = {
        "profile": PROFILE,
        "revision": REVISION,
        "responders": responders,
        "expected": expected,
        "content": {
            "path": "content-base.raw",
            "sha256": hashlib.sha256(content_base).hexdigest(),
            "body_digest": b64(base_body_digest),
        },
    }
    json_file(OUT / "profile.json", profile)

    base_header: dict[str, object] = {"alg": "EdDSA", "kid": "responder-sr-1", "typ": TYP}
    base_payload: dict[str, object] = {
        "aud": expected["audience"],
        "body_digest": b64(base_body_digest),
        "context_digest": b64(context_digest),
        "iat": 1_735_689_500,
        "iss": expected["issuer"],
        "provenance": provenance,
        "request_digest": b64(request_digest),
        "status": 200,
        "v": 1,
    }
    primary = privates["primary"]
    baseline = compact(base_header, base_payload, primary)

    cases: list[dict[str, Any]] = []

    def case(
        case_id: str,
        class_: str,
        compact_value: str,
        decode: str,
        verify: str,
        body_hashes: int | None = None,
        **extra: object,
    ) -> None:
        if body_hashes is None:
            body_hashes = 1 if verify == "valid" or class_ == "invalid_body" else 0
        record: dict[str, Any] = {
            "id": case_id,
            "class": class_,
            "compact": compact_value,
            "expected": {"decode": decode, "verify": verify, "body_hashes": body_hashes},
        }
        record.update(extra)
        cases.append(record)

    def signed(changes: dict[str, object], header: dict[str, object] | None = None, signer=None):
        return compact(header or base_header, {**base_payload, **changes}, signer or primary)

    # --- baselines -------------------------------------------------------------------------
    case("valid-baseline", "valid", baseline, "valid", "valid")
    case("valid-empty-provenance", "valid", signed({"provenance": []}), "valid", "valid")
    eight = [f"token-{index}=" + "v" * 240 for index in range(8)]
    case("valid-eight-provenance-tokens", "valid", signed({"provenance": eight}), "valid", "valid")
    alphabet_token = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~:@/+=-"
    )
    case(
        "valid-provenance-full-alphabet",
        "valid",
        signed({"provenance": [alphabet_token]}),
        "valid",
        "valid",
    )
    case(
        "valid-provenance-token-maximum-length",
        "valid_bound",
        signed({"provenance": ["t" * 256]}),
        "valid",
        "valid",
    )
    case(
        "valid-status-599",
        "valid",
        signed({"status": 599}),
        "valid",
        "valid",
        expected_overrides={"status": 599},
    )
    case(
        "valid-status-204-empty-content",
        "valid",
        signed({"status": 204, "body_digest": b64(body_digest(b""))}),
        "valid",
        "valid",
        expected_overrides={"status": 204, "content_base64url": ""},
    )
    for case_id, class_, iss, verdict in (
        ("uri-single-fragment-valid-control", "valid", "urn:x#a", "valid"),
        ("uri-double-fragment-rejected", "invalid_claim", "urn:x#a#b", "invalid"),
        ("uri-raw-brackets-rejected", "invalid_claim", "urn:x[foo]", "invalid"),
    ):
        case(
            case_id,
            class_,
            signed({"iss": iss}, {**base_header, "kid": "responder-sr-uri-check"}, privates["uri_check"]),
            verdict,
            verdict,
            responder="uri_check",
            expected_overrides={"issuer": iss},
        )

    # --- header ----------------------------------------------------------------------------
    for member in ("alg", "kid", "typ"):
        header = dict(base_header)
        del header[member]
        case(f"missing-header-{member}", "invalid_header", compact(header, base_payload, primary), "invalid", "invalid")
    case("unknown-header-member", "invalid_header", compact({**base_header, "extra": "x"}, base_payload, primary), "invalid", "invalid")
    for name, member, value in (
        ("wrong-alg", "alg", "none"),
        ("wrong-alg-es256-name", "alg", "ES256"),
        ("wrong-typ", "typ", "ba+content-assertion"),
        ("reserved-es256-typ", "typ", "ba+signed-response-es256"),
        ("wrong-kid-type", "kid", 1),
        ("kid-empty", "kid", ""),
        ("kid-colon", "kid", "responder:1"),
        ("kid-slash", "kid", "responder/1"),
        ("kid-at", "kid", "responder@1"),
        ("kid-129-bytes", "kid", "k" * 129),
    ):
        case(name, "invalid_header", compact({**base_header, member: value}, base_payload, primary), "invalid", "invalid")
    maximal_header = {**base_header, "kid": maximal_kid}
    case(
        "kid-128-bytes",
        "valid_bound",
        compact(maximal_header, base_payload, primary),
        "valid",
        "valid",
        responder="maximal",
        expected_overrides={"responder_valid_from": window["valid_from"], "responder_valid_before": window["valid_before"]},
    )

    # --- payload members --------------------------------------------------------------------
    for member in sorted(base_payload):
        payload = dict(base_payload)
        del payload[member]
        case(f"missing-payload-{member.replace('_', '-')}", "invalid_claim", compact(base_header, payload, primary), "invalid", "invalid")
    case("unknown-payload-member", "invalid_claim", signed({"extra": "urn:example:extra"}), "invalid", "invalid")
    for member, value in (
        ("iss", 1),
        ("aud", [expected["audience"]]),
        ("iat", "1735689500"),
        ("status", "200"),
        ("request_digest", 1),
        ("body_digest", 1),
        ("context_digest", 1),
        ("provenance", "build=1"),
        ("provenance", {"build": "1"}),
    ):
        suffix = "-object" if isinstance(value, dict) else ""
        case(f"wrong-type-{member.replace('_', '-')}{suffix}", "invalid_claim", signed({member: value}), "invalid", "invalid")
    for member in ("v", "iat", "status"):
        case(f"float-lexeme-{member}", "invalid_claim", signed({member: float(base_payload[member])}), "invalid", "invalid")
    for case_id, value in (("wrong-version-3", 3), ("wrong-version-0", 0), ("wrong-version-string", "1")):
        case(case_id, "invalid_claim", signed({"v": value}), "invalid", "invalid")
    for case_id, status in (("status-199", 199), ("status-600", 600), ("status-negative", -200), ("status-zero", 0)):
        case(case_id, "invalid_claim", signed({"status": status}), "invalid", "invalid")
    for case_id, iss in (("iss-empty", ""), ("iss-513-bytes", "u" * 513)):
        case(case_id, "invalid_claim", signed({"iss": iss}), "invalid", "invalid")
    case("aud-empty", "invalid_claim", signed({"aud": ""}), "invalid", "invalid")
    case("iat-over-magnitude", "invalid_claim", signed({"iat": MAGNITUDE + 1}), "invalid", "invalid")
    case("iat-under-negative-magnitude", "invalid_claim", signed({"iat": -MAGNITUDE - 1}), "invalid", "invalid")
    for member in ("request_digest", "body_digest", "context_digest"):
        for label, value in (
            ("short", b64(b"s" * 31)),
            ("long", b64(b"l" * 33)),
            ("padded", b64(b"p" * 32) + "="),
            ("alphabet", "+" + b64(b"a" * 32)[1:]),
            ("tagged", "sha256:" + b64(b"t" * 32)),
            ("noncanonical-trailing-bits", b64(b"n" * 32)[:-1] + "B"),
        ):
            case(f"{member.replace('_', '-')}-{label}", "invalid_encoding", signed({member: value}), "invalid", "invalid")
    for member in ("request_digest", "context_digest"):
        case(f"{member.replace('_', '-')}-all-zero", "invalid_claim", signed({member: b64(ZERO)}), "invalid", "invalid")
    case(
        "body-digest-all-zero-structurally-valid",
        "invalid_body",
        signed({"body_digest": b64(ZERO)}),
        "valid",
        "invalid",
    )

    # --- provenance -------------------------------------------------------------------------
    case("provenance-nine-tokens", "invalid_claim", signed({"provenance": [f"t{index}" for index in range(9)]}), "invalid", "invalid")
    case("provenance-empty-token", "invalid_claim", signed({"provenance": [""]}), "invalid", "invalid")
    case("provenance-token-257-bytes", "invalid_claim", signed({"provenance": ["t" * 257]}), "invalid", "invalid")
    case("provenance-duplicate-adjacent", "invalid_claim", signed({"provenance": ["a=1", "a=1"]}), "invalid", "invalid")
    case("provenance-duplicate-separated", "invalid_claim", signed({"provenance": ["a=1", "b=2", "a=1"]}), "invalid", "invalid")
    for label, token in (
        ("space", "a b"),
        ("quote", 'a"b'),
        ("hash", "a#b"),
        ("percent", "a%b"),
        ("comma", "a,b"),
        ("delete", "a\x7fb"),
        ("non-ascii", "aéb"),
        ("semicolon", "a;b"),
    ):
        case(f"provenance-out-of-alphabet-{label}", "invalid_claim", signed({"provenance": [token]}), "invalid", "invalid")
    case("provenance-non-string-item", "invalid_claim", signed({"provenance": [1]}), "invalid", "invalid")
    case("provenance-nested-array", "invalid_claim", signed({"provenance": [["a"]]}), "invalid", "invalid")
    case("provenance-object-item", "invalid_claim", signed({"provenance": [{"a": "b"}]}), "invalid", "invalid")
    case("provenance-null-item", "invalid_claim", signed({"provenance": [None]}), "invalid", "invalid")

    # --- canonical bytes --------------------------------------------------------------------
    noncanonical_header = b'{"typ":"ba+signed-response","kid":"responder-sr-1","alg":"EdDSA"}'
    case("noncanonical-header-order", "invalid_encoding", compact_from_bytes(noncanonical_header, canonical(base_payload), primary), "invalid", "invalid")
    noncanonical_payload = json.dumps(
        dict(reversed(tuple(base_payload.items()))), ensure_ascii=False, separators=(",", ":"), sort_keys=False
    ).encode()
    case("noncanonical-payload-order", "invalid_encoding", compact_from_bytes(canonical(base_header), noncanonical_payload, primary), "invalid", "invalid")
    spaced_payload = json.dumps(base_payload, ensure_ascii=False, separators=(", ", ": "), sort_keys=True).encode()
    case("noncanonical-payload-whitespace", "invalid_encoding", compact_from_bytes(canonical(base_header), spaced_payload, primary), "invalid", "invalid")
    duplicate_header = canonical(base_header).replace(b'{"alg":', b'{"alg":"EdDSA","alg":', 1)
    case("duplicate-header-member", "invalid_encoding", compact_from_bytes(duplicate_header, canonical(base_payload), primary), "invalid", "invalid")
    duplicate_payload = canonical(base_payload).replace(b'{"aud":', b'{"aud":"urn:example:requester:1","aud":', 1)
    case("duplicate-payload-member", "invalid_encoding", compact_from_bytes(canonical(base_header), duplicate_payload, primary), "invalid", "invalid")
    case("truncated-compact", "invalid_encoding", ".".join(baseline.split(".")[:2]), "invalid", "invalid")
    case("four-segments", "invalid_encoding", baseline + ".x", "invalid", "invalid")
    case("empty-signature-segment", "invalid_encoding", ".".join(baseline.split(".")[:2]) + ".", "invalid", "invalid")
    case("empty-compact", "invalid_encoding", "", "invalid", "invalid")
    case("signature-63-bytes", "invalid_encoding", resign_with_signature_width(baseline, 63), "invalid", "invalid")
    case("signature-65-bytes", "invalid_encoding", resign_with_signature_width(baseline, 65), "invalid", "invalid")
    case("padded-payload-segment", "invalid_encoding", ".".join((baseline.split(".")[0], baseline.split(".")[1] + "=", baseline.split(".")[2])), "invalid", "invalid")

    # --- verification: expected bindings ----------------------------------------------------
    for case_id, class_, overrides in (
        ("expected-issuer-mismatch", "invalid_context", {"issuer": "urn:example:responder:other"}),
        ("expected-audience-mismatch", "invalid_context", {"audience": "urn:example:requester:other"}),
        ("expected-status-mismatch", "invalid_context", {"status": 201}),
        ("expected-request-digest-mismatch", "invalid_context", {"request_digest": b64(b"r" * 32)}),
        ("expected-context-digest-mismatch", "invalid_context", {"context_digest": b64(b"c" * 32)}),
        ("expected-request-digest-zero", "invalid_context", {"request_digest": b64(ZERO)}),
        ("expected-context-digest-zero", "invalid_context", {"context_digest": b64(ZERO)}),
        ("expected-request-digest-wrong-width", "invalid_context", {"request_digest": b64(b"r" * 31)}),
        ("expected-context-digest-wrong-width", "invalid_context", {"context_digest": b64(b"c" * 33)}),
        ("expected-status-out-of-range", "invalid_context", {"status": 199}),
        ("expected-status-600", "invalid_context", {"status": 600}),
        ("expected-issuer-empty", "invalid_context", {"issuer": ""}),
        ("wrong-responder-key-id", "invalid_context", {"responder_key_id": "responder-sr-other"}),
    ):
        case(case_id, class_, baseline, "valid", "invalid", expected_overrides=overrides)
    case("wrong-responder-public-key", "invalid_signature", baseline, "valid", "invalid", expected_overrides={"responder_public_key": b64(publics["other"])})
    changed_content = content_base[:-2] + b'2"}'
    case(
        "content-one-byte-off",
        "invalid_body",
        baseline,
        "valid",
        "invalid",
        expected_overrides={"content_base64url": b64(changed_content)},
        tamper={"target": "expected.content", "meaning": "last digit of the result identifier changes from 1 to 2"},
    )
    case("content-empty-versus-nonempty", "invalid_body", baseline, "valid", "invalid", expected_overrides={"content_base64url": ""})
    case(
        "content-content-coded-versus-decoded",
        "invalid_body",
        baseline,
        "valid",
        "invalid",
        expected_overrides={"content_base64url": b64(b"\x1f\x8b" + content_base)},
    )
    case(
        "content-over-tightened-body-bound",
        "invalid_context",
        baseline,
        "valid",
        "invalid",
        bounds={"response_body_bytes": len(content_base) - 1},
    )
    case("content-at-tightened-body-bound", "valid_bound", baseline, "valid", "valid", bounds={"response_body_bytes": len(content_base)})

    # --- verification: key window containment ------------------------------------------------
    case("iat-at-valid-from", "valid", signed({"iat": window["valid_from"]}), "valid", "valid")
    case("iat-below-valid-from", "invalid_time", signed({"iat": window["valid_from"] - 1}), "valid", "invalid")
    case("iat-at-valid-before", "invalid_time", signed({"iat": window["valid_before"]}), "valid", "invalid")
    case("iat-one-below-valid-before", "valid", signed({"iat": window["valid_before"] - 1}), "valid", "valid")
    case(
        "iat-far-future-unbounded-key",
        "valid",
        signed({"iat": 4_000_000_000}, {**base_header, "kid": "responder-sr-unbounded"}),
        "valid",
        "valid",
        responder="unbounded",
    )
    case(
        "iat-below-valid-from-unbounded-key",
        "invalid_time",
        signed({"iat": window["valid_from"] - 1}, {**base_header, "kid": "responder-sr-unbounded"}),
        "valid",
        "invalid",
        responder="unbounded",
    )
    rotated_header = {**base_header, "kid": "responder-sr-2"}
    case("rotated-key-accepted", "valid", signed({"iat": 1_735_693_500}, rotated_header, privates["rotated"]), "valid", "valid", responder="rotated")
    case("rotated-key-before-its-window", "invalid_time", signed({"iat": 1_735_692_999}, rotated_header, privates["rotated"]), "valid", "invalid", responder="rotated")

    # --- verification: signature ------------------------------------------------------------
    case(
        "tampered-signature-byte",
        "tamper_meaningful_byte",
        tamper_signature(baseline),
        "valid",
        "invalid",
        tamper={"target": "compact.signature", "meaning": "middle byte of the Ed25519 signature", "xor": 1},
    )
    case("signature-by-other-key", "invalid_signature", compact(base_header, base_payload, privates["other"]), "valid", "invalid")
    case("signature-over-other-payload", "invalid_signature", ".".join(baseline.split(".")[:2] + [signed({"status": 201}).split(".")[2]]), "valid", "invalid")
    es_private = ec.generate_private_key(ec.SECP256R1())
    es_signing = b64(canonical({**base_header, "alg": "ES256"})) + "." + b64(canonical(base_payload))
    r, s = decode_dss_signature(es_private.sign(es_signing.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    case("es256-signed-confusion", "invalid_algorithm", es_signing + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")), "invalid", "invalid")
    es_typ_signing = b64(canonical({**base_header, "alg": "ES256", "typ": "ba+signed-response-es256"})) + "." + b64(canonical({**base_payload, "v": 3}))
    r, s = decode_dss_signature(es_private.sign(es_typ_signing.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    case("reserved-es256-variant-rejected", "invalid_algorithm", es_typ_signing + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")), "invalid", "invalid")

    # --- verification: bounds ---------------------------------------------------------------
    for bound_name in ("anchor_bytes", "compact_bytes"):
        case(f"{bound_name.replace('_bytes', '')}-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={bound_name: len(baseline)})
        case(f"{bound_name.replace('_bytes', '')}-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={bound_name: len(baseline) - 1})
    case("compact-bound-4096-baseline-accepted", "valid_bound", baseline, "valid", "valid", bounds={"compact_bytes": 4_096})
    maximal_payload = {
        **base_payload,
        "iss": "i" * 512,
        "aud": "a" * 512,
        "iat": -MAGNITUDE,
        "provenance": [chr(ord("a") + index) * 256 for index in range(8)],
    }
    maximal = compact(maximal_header, maximal_payload, primary)
    maximal_overrides = {"issuer": "i" * 512, "audience": "a" * 512}
    case("maximal-fields-accepted", "valid_bound", maximal, "valid", "valid", responder="maximal", expected_overrides=maximal_overrides)
    case("maximal-fields-anchor-bound-exact", "valid_bound", maximal, "valid", "valid", responder="maximal", expected_overrides=maximal_overrides, bounds={"anchor_bytes": len(maximal)})
    case("maximal-fields-compact-bound-4096-refused", "maximum_plus_one", maximal, "invalid", "invalid", responder="maximal", expected_overrides=maximal_overrides, bounds={"compact_bytes": 4_096})
    case("maximal-fields-identifier-bound-511-refused", "maximum_plus_one", maximal, "invalid", "invalid", responder="maximal", expected_overrides=maximal_overrides, bounds={"identifier_bytes": 511})

    encoded_segments = baseline.split(".")
    decoded_segments = [decoded_segment(baseline, index) for index in range(3)]
    header_bytes, payload_bytes = decoded_segments[:2]
    header_value = json.loads(header_bytes)
    payload_value = json.loads(payload_bytes)
    string_values = [v for d in (header_value, payload_value) for v in d.values() if isinstance(v, str)]
    string_values += payload_value["provenance"]
    integer_values = [v for v in payload_value.values() if isinstance(v, int) and not isinstance(v, bool)]
    deciding_limits = {
        "encoded_segment_bytes": max(len(segment) for segment in encoded_segments),
        "decoded_segment_bytes": max(len(segment) for segment in decoded_segments),
        "json_bytes": max(len(header_bytes), len(payload_bytes)),
        "jcs_bytes": max(len(header_bytes), len(payload_bytes)),
        "kid_bytes": len(str(base_header["kid"]).encode()),
        "string_bytes": max(len(value.encode()) for value in string_values),
        "key_bytes": max(len(key.encode()) for d in (header_value, payload_value) for key in d),
        "object_members": max(len(header_value), len(payload_value)),
        "array_items": len(payload_value["provenance"]),
        "total_nodes": len(payload_value) + 1 + len(payload_value["provenance"]),
        "number_lexeme_bytes": max(len(str(value).encode()) for value in integer_values),
    }
    for bound_name, exact in deciding_limits.items():
        stem = bound_name.replace("_bytes", "").replace("_", "-")
        case(f"{stem}-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={bound_name: exact})
        case(f"{stem}-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={bound_name: exact - 1})
    case("depth-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={"depth": 2})
    case("depth-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={"depth": 1})
    case("depth-bound-below-minimum", "invalid_bounds", baseline, "invalid", "invalid", bounds={"depth": 0})
    longest_identifier = max(len(str(base_payload[key]).encode()) for key in ("iss", "aud"))
    case("identifier-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={"identifier_bytes": longest_identifier})
    case("identifier-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={"identifier_bytes": longest_identifier - 1})
    negative = signed({"iat": -2_000}, {**base_header, "kid": "responder-sr-negative"})
    case("negative-magnitude-bound-exact", "valid_bound", negative, "valid", "valid", responder="negative", bounds={"integer_magnitude": 2_000})
    case("negative-magnitude-bound-minus-one", "maximum_plus_one", negative, "invalid", "invalid", responder="negative", bounds={"integer_magnitude": 1_999})
    positive_magnitude = max(abs(value) for value in integer_values)
    case("positive-magnitude-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={"integer_magnitude": positive_magnitude}, expected_overrides={"responder_valid_before": "unbounded"})
    case("positive-magnitude-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={"integer_magnitude": positive_magnitude - 1})
    case("bounds-widening-refused", "invalid_bounds", baseline, "invalid", "invalid", bounds={"response_body_bytes": RESPONSE_BODY_BYTES + 1})
    case("bounds-widening-anchor-refused", "invalid_bounds", baseline, "invalid", "invalid", bounds={"anchor_bytes": 8_193})
    case("fixed-width-change-refused", "invalid_bounds", baseline, "invalid", "invalid", bounds={"digest_bytes": 31})
    case("unknown-bound-refused", "invalid_bounds", baseline, "invalid", "invalid", bounds={"response_bytes": 4_096})

    # --- cross-profile -----------------------------------------------------------------------
    legacy_compacts = {
        "v1_grant": valid_legacy_compact(1),
        "v2_grant": valid_legacy_compact(2),
        "v3_grant": valid_legacy_compact(3),
        "loopback": json.loads((ROOT / "priv/conformance/application-profiles/local-loopback-http/v1/proof-cases.json").read_text())[0]["compact"],
        "role_attestation": json.loads((ROOT / "priv/conformance/attestation-profiles/role-attestation/v1/attestation-cases.json").read_text())[0]["compact"],
        "content_assertion": next(
            case_value["compact"]
            for case_value in json.loads((ROOT / "priv/conformance/attestation-profiles/content-assertion/v1/assertion-structure-cases.json").read_text())
            if case_value["id"] == "valid-genesis"
        ),
    }
    for legacy, compact_value in legacy_compacts.items():
        case(f"cross-profile-{legacy.replace('_', '-')}-rejected", "cross_profile", compact_value, "invalid", "invalid", legacy_accepts=[legacy])
    neutral = b64(canonical({"payload": {"status": 200, "v": 1}, "signature": b64(b"s" * 64)}))
    case("cross-profile-neutral-non-jws-rejected", "cross_profile", neutral, "invalid", "invalid", legacy_accepts=[])
    typ_swapped = signed({}, {**base_header, "typ": "ba+content-assertion"})
    case("cross-profile-typ-swap-resigned-rejected", "cross_profile", typ_swapped, "invalid", "invalid", legacy_accepts=[])

    # --- body digest cases ----------------------------------------------------------------------
    maximum_content = generated_content(RESPONSE_BODY_BYTES)
    digest_cases: list[dict[str, Any]] = [
        {"id": "content-base", "class": "valid", "input": {"content_file": "content-base.raw", "bounds": {}}, "expected": {"verdict": "valid", "digest": b64(base_body_digest)}},
        {"id": "content-empty", "class": "valid", "input": {"content_base64url": "", "bounds": {}}, "expected": {"verdict": "valid", "digest": b64(body_digest(b""))}},
        {"id": "content-one-byte", "class": "valid_bound", "input": {"content_base64url": b64(b"x"), "bounds": {}}, "expected": {"verdict": "valid", "digest": b64(body_digest(b"x"))}},
        {"id": "content-non-utf8", "class": "valid", "input": {"content_base64url": b64(b"\xff\xfe\x00\x01"), "bounds": {}}, "expected": {"verdict": "valid", "digest": b64(body_digest(b"\xff\xfe\x00\x01"))}},
        {"id": "content-tightened-exact", "class": "valid_bound", "input": {"content_base64url": b64(b"abcd"), "bounds": {"response_body_bytes": 4}}, "expected": {"verdict": "valid", "digest": b64(body_digest(b"abcd"))}},
        {"id": "content-tightened-too-long", "class": "maximum_plus_one", "input": {"content_base64url": b64(b"abcde"), "bounds": {"response_body_bytes": 4}}, "expected": {"verdict": "invalid"}},
        {"id": "content-bound-widening", "class": "invalid_bounds", "input": {"content_base64url": b64(b"x"), "bounds": {"response_body_bytes": RESPONSE_BODY_BYTES + 1}}, "expected": {"verdict": "invalid"}},
        {"id": "content-bound-zero-refused", "class": "invalid_bounds", "input": {"content_base64url": "", "bounds": {"response_body_bytes": 0}}, "expected": {"verdict": "invalid"}},
        {
            "id": "content-changed-byte",
            "class": "tamper_meaningful_byte",
            "input": {"content_base64url": b64(changed_content), "bounds": {}},
            "expected": {"verdict": "valid", "digest": b64(body_digest(changed_content))},
            "tamper": {"base_case": "content-base", "target": "content", "meaning": "last digit of the result identifier changes from 1 to 2"},
        },
        {"id": "content-differs-from-plain-sha256", "class": "valid", "input": {"content_file": "content-base.raw", "bounds": {}}, "expected": {"verdict": "valid", "digest": b64(base_body_digest), "plain_sha256": b64(hashlib.sha256(content_base).digest())}},
        {"id": "content-coded-versus-decoded", "class": "valid", "input": {"content_base64url": b64(b"\x1f\x8b" + content_base), "bounds": {}}, "expected": {"verdict": "valid", "digest": b64(body_digest(b"\x1f\x8b" + content_base)), "decoded_digest": b64(base_body_digest)}},
        {
            "id": "content-generated-maximum",
            "class": "valid_bound",
            "input": {"content_generator": {"rule": "byte_i_is_i_mod_251", "length": RESPONSE_BODY_BYTES}, "bounds": {}},
            "expected": {"verdict": "valid", "digest": b64(body_digest(maximum_content))},
        },
        {
            "id": "content-generated-maximum-plus-one",
            "class": "maximum_plus_one",
            "input": {"content_generator": {"rule": "byte_i_is_i_mod_251", "length": RESPONSE_BODY_BYTES + 1}, "bounds": {}},
            "expected": {"verdict": "invalid"},
        },
    ]

    files = {
        "response-structure-cases.json": [c for c in cases if c["class"] in STRUCTURE_FILE_CLASSES],
        "response-claim-cases.json": [c for c in cases if c["class"] in CLAIM_FILE_CLASSES],
        "response-verification-cases.json": [c for c in cases if c["class"] in VERIFICATION_FILE_CLASSES],
        "response-bound-cases.json": [c for c in cases if c["class"] in BOUND_FILE_CLASSES],
    }
    assert sum(len(v) for v in files.values()) == len(cases), "a case class is not filed"
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)), "duplicate case id"
    json_file(OUT / "body-digest-cases.json", digest_cases)
    for name, filed in files.items():
        json_file(OUT / name, filed)

    indexed_paths = [
        "profile.json",
        "body-digest-cases.json",
        "response-structure-cases.json",
        "response-claim-cases.json",
        "response-verification-cases.json",
        "response-bound-cases.json",
        "content-base.raw",
    ]
    for name in indexed_paths[:6]:
        size = (OUT / name).stat().st_size
        if size > 65_536:
            raise RuntimeError(f"{name} exceeds corpus-loader json_bytes: {size}")
    index = {
        "profile": PROFILE,
        "revision": REVISION,
        "response_cases": len(cases),
        "body_digest_cases": len(digest_cases),
        "files": [{"path": path, "sha256": hashlib.sha256((OUT / path).read_bytes()).hexdigest()} for path in indexed_paths],
        "private_material_tracked": False,
    }
    json_file(OUT / "index.json", index)
    print(
        json.dumps(
            {
                "response_cases": len(cases),
                "files": {name: len(filed) for name, filed in files.items()},
                "body_digest_cases": len(digest_cases),
                "index_sha256": hashlib.sha256((OUT / "index.json").read_bytes()).hexdigest(),
                "empty_body_digest_hex": body_digest(b"").hex(),
                "maximum_body_digest_hex": body_digest(maximum_content).hex(),
                "sizes": {path: (OUT / path).stat().st_size for path in indexed_paths},
                "baseline_compact_bytes": len(baseline),
                "maximal_compact_bytes": len(maximal),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
