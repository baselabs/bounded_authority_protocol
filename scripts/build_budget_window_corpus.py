#!/usr/bin/env python3
"""Build the language-neutral ``bap-budget-window/1`` corpus.

This generator is independent of every verifier implementation. It derives bytes from the
normative specification, uses real ephemeral Ed25519/ECDSA keys, and serializes public material
only. Private keys remain in process memory and are never written. The grant fixtures are the
certified contract-major 1, 2, and 3 envelope cases, so the grant digest can be compared with the
raw ``ath`` of a real proof. Run with
``uv run --with cryptography python3 scripts/build_budget_window_corpus.py``.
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
OUT = ROOT / "priv/conformance/attestation-profiles/budget-window/v1"
PROFILE = "bap-budget-window/1"
TYP = "ba+budget-window"
REVISION = 1
MAGNITUDE = 9_007_199_254_740_991
STRUCTURE_CLASSES = {"valid", "invalid_header", "invalid_encoding"}
CLAIM_CLASSES = {"invalid_claim"}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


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


def compact_from_bytes(header_bytes: bytes, payload_bytes: bytes, signer) -> str:
    signing = b64(header_bytes) + "." + b64(payload_bytes)
    return signing + "." + b64(signer.sign(signing.encode("ascii")))


def compact(header: dict[str, object], payload: dict[str, object], signer) -> str:
    return compact_from_bytes(canonical(header), canonical(payload), signer)


def tamper_signature(compact_value: str, index: int | None = None, xor: int = 1) -> str:
    protected, payload, signature = compact_value.split(".")
    raw = bytearray(unb64(signature))
    raw[len(raw) // 2 if index is None else index] ^= xor
    return ".".join((protected, payload, b64(bytes(raw))))


def envelope_fixture(major: int) -> dict[str, str]:
    path = ROOT / f"priv/conformance/v{major}/corpus/cases/envelope/check.json"
    for case in json.loads(path.read_text())["cases"]:
        if case["surface"] == "check_envelope" and case["expected"]["verdict"] == "valid":
            proof_payload = json.loads(unb64(case["input"]["proof"].split(".")[1]))
            return {"grant": case["input"]["grant"], "proof": case["input"]["proof"], "ath": proof_payload["ath"]}
    raise RuntimeError(f"no valid v{major} envelope case")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    privates = {name: ed25519.Ed25519PrivateKey.generate() for name in ("primary", "rotated", "other")}
    publics = {name: raw_public(private) for name, private in privates.items()}
    window = {"valid_from": 1_735_689_000, "valid_before": 1_735_694_000}
    attestors: dict[str, dict[str, object]] = {
        "primary": {"key_id": "attestor-bw-1", "public_key": b64(publics["primary"]), **window},
        "rotated": {"key_id": "attestor-bw-2", "public_key": b64(publics["rotated"]), "valid_from": 1_735_693_000, "valid_before": 1_735_698_000},
        "other": {"key_id": "attestor-bw-other", "public_key": b64(publics["other"]), **window},
        "unbounded": {"key_id": "attestor-bw-unbounded", "public_key": b64(publics["primary"]), "valid_from": 1_735_689_000, "valid_before": "unbounded"},
        "small": {"key_id": "attestor-bw-small", "public_key": b64(publics["primary"]), "valid_from": 0, "valid_before": 1_000},
    }
    grants = {f"v{major}": envelope_fixture(major) for major in (1, 2, 3)}
    for fixture in grants.values():
        assert b64(hashlib.sha256(fixture["grant"].encode("ascii")).digest()) == fixture["ath"]
    grant_digest = hashlib.sha256(grants["v2"]["grant"].encode("ascii")).digest()

    expected = {
        "issuer": "urn:example:issuer:1",
        "audience": "urn:example:acceptor:1",
        "budget": "urn:example:budget:1",
        "unit": "USD",
        "grant_digest": b64(grant_digest),
        "min_seq": 1,
        "max_age": 600,
        "now": 1_735_690_000,
    }
    profile = {"profile": PROFILE, "revision": REVISION, "attestors": attestors, "expected": expected, "grants": grants}
    json_file(OUT / "profile.json", profile)

    base_header: dict[str, object] = {"alg": "EdDSA", "kid": "attestor-bw-1", "typ": TYP}
    base_payload: dict[str, object] = {
        "allot": 50_000,
        "aud": expected["audience"],
        "budget": expected["budget"],
        "exp": 1_735_690_200,
        "grant_digest": b64(grant_digest),
        "iat": 1_735_689_500,
        "iss": expected["issuer"],
        "jti": "urn:example:budget-attestation:1",
        "nbf": 1_735_689_600,
        "seq": 3,
        "unit": expected["unit"],
        "v": 1,
        "window_end": 1_735_692_600,
        "window_start": 1_735_689_000,
    }
    primary = privates["primary"]
    baseline = compact(base_header, base_payload, primary)

    cases: list[dict[str, Any]] = []

    def case(case_id: str, class_: str, compact_value: str, decode: str, verify: str, **extra: object) -> None:
        record: dict[str, Any] = {"id": case_id, "class": class_, "compact": compact_value, "expected": {"decode": decode, "verify": verify}}
        record.update(extra)
        cases.append(record)

    def signed(changes: dict[str, object], header: dict[str, object] | None = None, signer=None) -> str:
        return compact(header or base_header, {**base_payload, **changes}, signer or primary)

    # --- baselines and claims ----------------------------------------------------------------
    case("valid-baseline", "valid", baseline, "valid", "valid")
    case("valid-allot-zero-pause", "valid", signed({"allot": 0}), "valid", "valid")
    case("valid-allot-maximum", "valid_bound", signed({"allot": MAGNITUDE}), "valid", "valid")
    case("valid-seq-maximum", "valid_bound", signed({"seq": MAGNITUDE}), "valid", "valid")
    case("valid-window-equals-validity", "valid", signed({"window_start": base_payload["nbf"], "window_end": base_payload["exp"]}), "valid", "valid")
    case("valid-iat-equals-nbf", "valid", signed({"iat": base_payload["nbf"]}), "valid", "valid")
    case("valid-count-meter-unit", "valid", signed({"unit": "urn:example:uses", "allot": 3}), "valid", "valid", expected_overrides={"unit": "urn:example:uses"})
    for member in ("alg", "kid", "typ"):
        header = dict(base_header)
        del header[member]
        case(f"missing-header-{member}", "invalid_header", compact(header, base_payload, primary), "invalid", "invalid")
    case("unknown-header-member", "invalid_header", compact({**base_header, "extra": "x"}, base_payload, primary), "invalid", "invalid")
    for name, member, value in (("wrong-alg", "alg", "none"), ("wrong-typ", "typ", "ba+content-assertion"), ("wrong-kid-type", "kid", 1), ("kid-colon", "kid", "attestor:1")):
        case(name, "invalid_header", compact({**base_header, member: value}, base_payload, primary), "invalid", "invalid")
    for member in sorted(base_payload):
        payload = dict(base_payload)
        del payload[member]
        case(f"missing-payload-{member.replace('_', '-')}", "invalid_claim", compact(base_header, payload, primary), "invalid", "invalid")
    case("unknown-payload-member", "invalid_claim", signed({"cap": 100_000}), "invalid", "invalid")
    case("spent-member-rejected", "invalid_claim", signed({"spent": 1}), "invalid", "invalid")
    for case_id, value in (("wrong-version-0", 0), ("wrong-version-2", 2), ("wrong-version-float", 1.0), ("wrong-version-string", "1")):
        case(case_id, "invalid_claim", signed({"v": value}), "invalid", "invalid")
    for member in ("allot", "seq", "window_start", "window_end", "iat", "nbf", "exp"):
        case(f"float-lexeme-{member.replace('_', '-')}", "invalid_claim", signed({member: float(base_payload[member])}), "invalid", "invalid")
        case(f"string-lexeme-{member.replace('_', '-')}", "invalid_claim", signed({member: str(base_payload[member])}), "invalid", "invalid")
        case(f"null-{member.replace('_', '-')}", "invalid_claim", signed({member: None}), "invalid", "invalid")
        if member not in ("allot",):
            pass
    case("negative-zero-allot", "invalid_claim", compact_from_bytes(canonical(base_header), canonical(base_payload).replace(b'"allot":50000', b'"allot":-0'), primary), "invalid", "invalid")
    for member in ("jti", "iss", "aud", "budget", "unit"):
        case(f"wrong-type-{member}", "invalid_claim", signed({member: 1}), "invalid", "invalid")
        case(f"empty-{member}", "invalid_claim", signed({member: ""}), "invalid", "invalid")
    case("aud-array", "invalid_claim", signed({"aud": [expected["audience"]]}), "invalid", "invalid")
    case("iss-513-bytes", "invalid_claim", signed({"iss": "u" * 513}), "invalid", "invalid")
    case("iss-colon-not-uri", "invalid_claim", signed({"iss": "urn:x#a#b"}), "invalid", "invalid")
    for label, value in (("short", b64(b"s" * 31)), ("long", b64(b"l" * 33)), ("padded", b64(b"p" * 32) + "="), ("alphabet", "+" + b64(b"a" * 32)[1:]), ("tagged", "sha256:" + b64(b"t" * 32))):
        case(f"grant-digest-{label}", "invalid_encoding", signed({"grant_digest": value}), "invalid", "invalid")
    case("allot-negative", "invalid_claim", signed({"allot": -1}), "invalid", "invalid")
    case("allot-over-maximum", "invalid_claim", signed({"allot": MAGNITUDE + 1}), "invalid", "invalid")
    case("seq-zero", "invalid_claim", signed({"seq": 0}), "invalid", "invalid")
    case("seq-negative", "invalid_claim", signed({"seq": -1}), "invalid", "invalid")
    case("window-start-equals-end", "invalid_claim", signed({"window_start": base_payload["window_end"]}), "invalid", "invalid")
    case("nbf-before-window-start", "invalid_claim", signed({"window_start": base_payload["nbf"] + 1}), "invalid", "invalid")
    case("exp-after-window-end", "invalid_claim", signed({"window_end": base_payload["exp"] - 1}), "invalid", "invalid")
    case("iat-after-nbf", "invalid_claim", signed({"iat": base_payload["nbf"] + 1}), "invalid", "invalid")
    case("nbf-equals-exp", "invalid_claim", signed({"nbf": base_payload["exp"]}), "invalid", "invalid")
    case("inverted-validity", "invalid_claim", signed({"nbf": base_payload["exp"] + 1}), "invalid", "invalid")
    for member in ("window_start", "window_end", "iat", "nbf", "exp"):
        case(f"negative-{member.replace('_', '-')}", "invalid_claim", signed({member: -1}), "invalid", "invalid")
    noncanonical_header = b'{"typ":"ba+budget-window","kid":"attestor-bw-1","alg":"EdDSA"}'
    case("noncanonical-header-order", "invalid_encoding", compact_from_bytes(noncanonical_header, canonical(base_payload), primary), "invalid", "invalid")
    noncanonical_payload = json.dumps(dict(reversed(tuple(base_payload.items()))), ensure_ascii=False, separators=(",", ":"), sort_keys=False).encode()
    case("noncanonical-payload-order", "invalid_encoding", compact_from_bytes(canonical(base_header), noncanonical_payload, primary), "invalid", "invalid")
    duplicate_header = canonical(base_header).replace(b'{"alg":', b'{"alg":"EdDSA","alg":', 1)
    case("duplicate-header-member", "invalid_encoding", compact_from_bytes(duplicate_header, canonical(base_payload), primary), "invalid", "invalid")
    duplicate_payload = canonical(base_payload).replace(b'{"allot":', b'{"allot":1,"allot":', 1)
    case("duplicate-payload-member", "invalid_encoding", compact_from_bytes(canonical(base_header), duplicate_payload, primary), "invalid", "invalid")
    case("truncated-compact", "invalid_encoding", ".".join(baseline.split(".")[:2]), "invalid", "invalid")
    case("empty-compact", "invalid_encoding", "", "invalid", "invalid")
    case("signature-63-bytes", "invalid_encoding", ".".join(baseline.split(".")[:2]) + "." + b64(b"s" * 63), "invalid", "invalid")
    case("oversized-compact", "invalid_encoding", signed({"jti": "j" * 8_000}), "invalid", "invalid")
    case("allot-1000-under-tightened-magnitude", "valid_bound", signed({"allot": 1_000, "seq": 1, "window_start": 0, "window_end": 999, "iat": 100, "nbf": 100, "exp": 900}, {**base_header, "kid": "attestor-bw-small"}), "valid", "valid", attestor="small", bounds={"integer_magnitude": 1_000}, expected_overrides={"now": 500, "max_age": 400})
    case("allot-1001-over-tightened-magnitude", "maximum_plus_one", signed({"allot": 1_001, "seq": 1, "window_start": 0, "window_end": 999, "iat": 100, "nbf": 100, "exp": 900}, {**base_header, "kid": "attestor-bw-small"}), "invalid", "invalid", attestor="small", bounds={"integer_magnitude": 1_000}, expected_overrides={"now": 500, "max_age": 400})

    # --- verification -------------------------------------------------------------------------
    for case_id, class_, overrides in (
        ("wrong-attestor-key-id", "invalid_context", {"attestor_key_id": "attestor-bw-other"}),
        ("expected-issuer-mismatch", "invalid_context", {"issuer": "urn:example:issuer:other"}),
        ("expected-audience-mismatch", "invalid_context", {"audience": "urn:example:acceptor:other"}),
        ("expected-budget-mismatch", "invalid_context", {"budget": "urn:example:budget:other"}),
        ("expected-unit-mismatch", "invalid_context", {"unit": "EUR"}),
        ("expected-unit-case-mismatch", "invalid_context", {"unit": "usd"}),
        ("expected-grant-digest-other-major", "invalid_context", {"grant_digest": b64(hashlib.sha256(grants["v3"]["grant"].encode("ascii")).digest())}),
        ("expected-grant-digest-wrong-width", "invalid_context", {"grant_digest": b64(b"g" * 31)}),
        ("now-before-nbf", "invalid_time", {"now": base_payload["nbf"] - 1}),
        ("now-at-exp", "invalid_time", {"now": base_payload["exp"]}),
        ("max-age-exceeded-by-one", "invalid_time", {"now": base_payload["iat"] + 601}),
        ("min-seq-above", "invalid_context", {"min_seq": 4}),
        ("expected-now-bool", "invalid_context", {"now": True}),
        ("expected-min-seq-bool", "invalid_context", {"min_seq": True}),
        ("expected-max-age-negative", "invalid_context", {"max_age": -1}),
        ("expected-now-over-magnitude", "invalid_context", {"now": MAGNITUDE + 1}),
    ):
        case(case_id, class_, baseline, "valid", "invalid", expected_overrides=overrides)
    for case_id, overrides in (
        ("now-at-nbf", {"now": base_payload["nbf"]}),
        ("now-one-below-exp", {"now": base_payload["exp"] - 1, "max_age": 700}),
        ("max-age-exact", {"now": base_payload["iat"] + 600}),
        ("min-seq-equal", {"min_seq": 3}),
        ("min-seq-zero-first-contact", {"min_seq": 0}),
    ):
        case(case_id, "valid", baseline, "valid", "valid", expected_overrides=overrides)
    case("max-age-maximum-now-maximum", "valid_bound", signed({"iat": 0, "nbf": 0, "exp": MAGNITUDE, "window_start": 0, "window_end": MAGNITUDE}, {**base_header, "kid": "attestor-bw-unbounded"}), "valid", "valid", attestor="unbounded", expected_overrides={"now": MAGNITUDE - 1, "max_age": MAGNITUDE, "attestor_valid_from": 0})
    case("max-age-maximum-minus-one-refused", "invalid_time", signed({"iat": 0, "nbf": 0, "exp": MAGNITUDE, "window_start": 0, "window_end": MAGNITUDE}, {**base_header, "kid": "attestor-bw-unbounded"}), "valid", "invalid", attestor="unbounded", expected_overrides={"now": MAGNITUDE - 1, "max_age": MAGNITUDE - 2, "attestor_valid_from": 0})
    case("wrong-attestor-public-key", "invalid_signature", baseline, "valid", "invalid", expected_overrides={"attestor_public_key": b64(publics["other"])})
    case("iat-before-key-window", "invalid_time", signed({"iat": window["valid_from"] - 1, "window_start": window["valid_from"] - 1}), "valid", "invalid")
    case("nbf-before-key-window", "invalid_time", signed({"iat": window["valid_from"] - 2, "nbf": window["valid_from"] - 1, "window_start": window["valid_from"] - 2}), "valid", "invalid", expected_overrides={"now": window["valid_from"] - 1, "max_age": 10})
    case("exp-at-key-window-ceiling", "valid", signed({"exp": window["valid_before"], "window_end": window["valid_before"]}), "valid", "valid")
    case("exp-beyond-key-window", "invalid_time", signed({"exp": window["valid_before"] + 1, "window_end": window["valid_before"] + 1}), "valid", "invalid")
    case("exp-beyond-unbounded-key-accepted", "valid", signed({"exp": window["valid_before"] + 1, "window_end": window["valid_before"] + 1}, {**base_header, "kid": "attestor-bw-unbounded"}), "valid", "valid", attestor="unbounded")
    case("tampered-signature-r-byte", "tamper_meaningful_byte", tamper_signature(baseline, 5), "valid", "invalid", tamper={"target": "compact.signature", "meaning": "byte 5 of R", "xor": 1})
    case("tampered-signature-s-byte", "tamper_meaningful_byte", tamper_signature(baseline, 40), "valid", "invalid", tamper={"target": "compact.signature", "meaning": "byte 40 of S", "xor": 1})
    altered = ".".join([baseline.split(".")[0], signed({"allot": 60_000}).split(".")[1], baseline.split(".")[2]])
    case("allot-altered-under-original-signature", "invalid_signature", altered, "valid", "invalid")
    case("signature-by-other-key", "invalid_signature", compact(base_header, base_payload, privates["other"]), "valid", "invalid")
    es_private = ec.generate_private_key(ec.SECP256R1())
    es_signing = b64(canonical({**base_header, "alg": "ES256"})) + "." + b64(canonical(base_payload))
    r, s = decode_dss_signature(es_private.sign(es_signing.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    case("es256-signed-confusion", "invalid_algorithm", es_signing + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")), "invalid", "invalid")
    for bound_name in ("anchor_bytes", "compact_bytes"):
        case(f"{bound_name.replace('_bytes', '')}-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={bound_name: len(baseline)})
        case(f"{bound_name.replace('_bytes', '')}-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={bound_name: len(baseline) - 1})
    longest_identifier = max(len(str(base_payload[key]).encode()) for key in ("jti", "iss", "aud", "budget", "unit"))
    case("identifier-bound-exact", "valid_bound", baseline, "valid", "valid", bounds={"identifier_bytes": longest_identifier})
    case("identifier-bound-minus-one", "maximum_plus_one", baseline, "invalid", "invalid", bounds={"identifier_bytes": longest_identifier - 1})
    case("bounds-widening-refused", "invalid_bounds", baseline, "invalid", "invalid", bounds={"anchor_bytes": 8_193})
    case("fixed-width-change-refused", "invalid_bounds", baseline, "invalid", "invalid", bounds={"digest_bytes": 31})
    legacy_compacts = {
        "v1_grant": grants["v1"]["grant"],
        "v2_grant": grants["v2"]["grant"],
        "v3_grant": grants["v3"]["grant"],
        "loopback": json.loads((ROOT / "priv/conformance/application-profiles/local-loopback-http/v1/proof-cases.json").read_text())[0]["compact"],
        "role_attestation": json.loads((ROOT / "priv/conformance/attestation-profiles/role-attestation/v1/attestation-cases.json").read_text())[0]["compact"],
        "content_assertion": next(c["compact"] for c in json.loads((ROOT / "priv/conformance/attestation-profiles/content-assertion/v1/assertion-structure-cases.json").read_text()) if c["id"] == "valid-genesis"),
        "signed_response": next(c["compact"] for c in json.loads((ROOT / "priv/conformance/attestation-profiles/signed-response-http/v1/response-structure-cases.json").read_text()) if c["id"] == "valid-baseline"),
    }
    for legacy, compact_value in legacy_compacts.items():
        case(f"cross-profile-{legacy.replace('_', '-')}-rejected", "cross_profile", compact_value, "invalid", "invalid", legacy_accepts=[legacy])
    case("cross-profile-typ-swap-resigned-rejected", "cross_profile", signed({}, {**base_header, "typ": "ba+role-attestation"}), "invalid", "invalid", legacy_accepts=[])

    # --- headroom -----------------------------------------------------------------------------
    headroom_cases: list[dict[str, Any]] = []
    maximal = signed({"allot": MAGNITUDE})
    paused = signed({"allot": 0})
    for case_id, class_, compact_value, draw, verdict, headroom, extra in (
        ("headroom-draw-zero", "valid", baseline, 0, "ok", 50_000, {}),
        ("headroom-draw-equal", "valid_bound", baseline, 50_000, "ok", 0, {}),
        ("headroom-draw-exceeds-by-one", "maximum_plus_one", baseline, 50_001, "exceeded", None, {}),
        ("headroom-partial", "valid", baseline, 12_345, "ok", 37_655, {}),
        ("headroom-pause-zero-draw", "valid", paused, 0, "ok", 0, {}),
        ("headroom-pause-one-draw", "maximum_plus_one", paused, 1, "exceeded", None, {}),
        ("headroom-maximum-allot-full-draw", "valid_bound", maximal, MAGNITUDE, "ok", 0, {}),
        ("headroom-maximum-allot-zero-draw", "valid_bound", maximal, 0, "ok", MAGNITUDE, {}),
        ("headroom-negative-draw", "invalid_claim", baseline, -1, "exceeded", None, {}),
        ("headroom-bool-draw", "invalid_claim", baseline, True, "exceeded", None, {}),
        ("headroom-float-draw", "invalid_claim", baseline, 1.0, "exceeded", None, {}),
        ("headroom-string-draw", "invalid_claim", baseline, "1", "exceeded", None, {}),
        ("headroom-null-draw", "invalid_claim", baseline, None, "exceeded", None, {}),
        ("headroom-decoded-not-facts", "invalid_facts", baseline, 0, "exceeded", None, {"use_decoded": True}),
        ("headroom-forged-verification-marker", "invalid_facts", baseline, 0, "exceeded", None, {"facts_overrides": {"verification": "not_evaluated"}}),
        ("headroom-forged-trust-marker", "invalid_facts", baseline, 0, "exceeded", None, {"facts_overrides": {"trust": "evaluated"}}),
        ("headroom-malformed-facts-digest", "invalid_facts", baseline, 0, "exceeded", None, {"facts_overrides": {"digest": b64(b"x" * 31)}}),
        ("headroom-negative-allot-facts", "invalid_facts", baseline, 0, "exceeded", None, {"facts_overrides": {"allot": -1}}),
    ):
        record: dict[str, Any] = {"id": case_id, "class": class_, "attestation": compact_value, "draw": draw, "expected": {"verdict": verdict}}
        if headroom is not None:
            record["expected"]["headroom"] = headroom
        record.update(extra)
        headroom_cases.append(record)

    # --- equivocation -------------------------------------------------------------------------
    fork = signed({"allot": 60_000, "jti": "urn:example:budget-attestation:1b"})
    other_seq = signed({"seq": 4, "jti": "urn:example:budget-attestation:2"})
    other_budget = signed({"budget": "urn:example:budget:2"})
    other_iss = signed({"iss": "urn:example:issuer:2"})
    equivocation_cases: list[dict[str, Any]] = [
        {"id": "equivocation-same-seq-different-digest", "class": "equivocation", "a": {"compact": baseline}, "b": {"compact": fork}, "expected": {"equivocation": True}},
        {"id": "equivocation-symmetric", "class": "equivocation", "a": {"compact": fork}, "b": {"compact": baseline}, "expected": {"equivocation": True}},
        {"id": "equivocation-same-digest", "class": "valid", "a": {"compact": baseline}, "b": {"compact": baseline}, "expected": {"equivocation": False}},
        {"id": "equivocation-different-seq", "class": "valid", "a": {"compact": baseline}, "b": {"compact": other_seq}, "expected": {"equivocation": False}},
        {"id": "equivocation-different-budget", "class": "valid", "a": {"compact": baseline}, "b": {"compact": other_budget, "expected_overrides": {"budget": "urn:example:budget:2"}}, "expected": {"equivocation": False}},
        {"id": "equivocation-different-issuer", "class": "valid", "a": {"compact": baseline}, "b": {"compact": other_iss, "expected_overrides": {"issuer": "urn:example:issuer:2"}}, "expected": {"equivocation": False}},
        {"id": "equivocation-decoded-input", "class": "invalid_facts", "a": {"compact": baseline}, "b": {"compact": fork, "use_decoded": True}, "expected": {"equivocation": False}},
        {"id": "equivocation-forged-marker", "class": "invalid_facts", "a": {"compact": baseline}, "b": {"compact": fork, "facts_overrides": {"trust": "evaluated"}}, "expected": {"equivocation": False}},
    ]

    # --- grant digest -------------------------------------------------------------------------
    grant_digest_cases: list[dict[str, Any]] = []
    for major in ("v1", "v2", "v3"):
        grant_digest_cases.append({"id": f"grant-digest-{major}-equals-proof-ath", "class": "valid", "input": {"grant": major, "bounds": {}}, "expected": {"verdict": "valid", "digest": grants[major]["ath"], "equals_proof_ath_of": major}})
    for case_id, class_, value, bounds, verdict in (
        ("grant-digest-non-compact", "invalid_encoding", "not a compact", {}, "invalid"),
        ("grant-digest-two-segments", "invalid_encoding", "a.b", {}, "invalid"),
        ("grant-digest-empty", "invalid_encoding", "", {}, "invalid"),
        ("grant-digest-over-compact-bound", "maximum_plus_one", grants["v2"]["grant"], {"compact_bytes": len(grants["v2"]["grant"]) - 1}, "invalid"),
        ("grant-digest-at-compact-bound", "valid_bound", grants["v2"]["grant"], {"compact_bytes": len(grants["v2"]["grant"])}, "valid"),
        ("grant-digest-attestation-bytes-not-parsed", "valid", baseline, {}, "valid"),
        ("grant-digest-widening-refused", "invalid_bounds", grants["v2"]["grant"], {"compact_bytes": 65_537}, "invalid"),
    ):
        record = {"id": case_id, "class": class_, "input": {"compact": value, "bounds": bounds}, "expected": {"verdict": verdict}}
        if verdict == "valid":
            record["expected"]["digest"] = b64(hashlib.sha256(value.encode("ascii")).digest())
        grant_digest_cases.append(record)

    # --- successor ----------------------------------------------------------------------------
    rotated = privates["rotated"]
    rotated_header = {**base_header, "kid": "attestor-bw-2"}
    next_window = {"window_start": 1_735_692_600, "window_end": 1_735_696_200, "iat": 1_735_693_100, "nbf": 1_735_693_200, "exp": 1_735_693_800}
    successor_payload = {**base_payload, **next_window, "seq": 4, "jti": "urn:example:budget-attestation:2", "allot": 40_000}
    predecessor_artifact = {"compact": baseline, "attestor": "primary"}
    successor_cases: list[dict[str, Any]] = []

    def successor_case(case_id: str, class_: str, payload: dict[str, object], relation: str, *, header: dict[str, object] | None = None, signer=None, attestor: str = "rotated", facts_overrides: dict[str, object] | None = None, artifact_verdict: str = "valid", compact_override: str | None = None, predecessor: dict[str, Any] | None = None, extra_overrides: dict[str, object] | None = None) -> None:
        compact_value = compact_override or compact(header or rotated_header, payload, signer or rotated)
        overrides: dict[str, object] = {"issuer": payload["iss"], "audience": payload["aud"], "budget": payload["budget"], "unit": payload["unit"], "grant_digest": payload["grant_digest"], "now": payload["nbf"], "max_age": 10_000, "min_seq": 0, **(extra_overrides or {})}
        artifact: dict[str, Any] = {"compact": compact_value, "attestor": attestor, "expected_overrides": overrides}
        if facts_overrides:
            artifact["facts_overrides"] = facts_overrides
        successor_cases.append({"id": case_id, "class": class_, "predecessor": predecessor or predecessor_artifact, "successor": artifact, "expected": {"predecessor": "valid", "successor": artifact_verdict, "relation": relation}})

    successor_case("successor-next-window", "valid", successor_payload, "valid")
    successor_case("successor-same-window-higher-seq", "valid", {**base_payload, "seq": 4, "jti": "urn:example:budget-attestation:2", "iat": base_payload["iat"] + 60}, "valid", header=base_header, signer=primary, attestor="primary")
    successor_case("successor-seq-gap", "valid", {**successor_payload, "seq": 9}, "valid")
    successor_case("successor-changed-audience", "valid", {**successor_payload, "aud": "urn:example:acceptor:2"}, "valid")
    successor_case("successor-changed-grant", "valid", {**successor_payload, "grant_digest": b64(hashlib.sha256(grants["v3"]["grant"].encode("ascii")).digest())}, "valid")
    successor_case("successor-changed-allot-and-key", "valid", {**successor_payload, "allot": 0}, "valid")
    successor_case("successor-same-jti-accepted", "valid", {**successor_payload, "jti": base_payload["jti"]}, "valid")
    successor_case("successor-overlapping-window", "invalid_successor_relation", {**successor_payload, "window_start": base_payload["window_end"] - 1}, "invalid")
    successor_case("successor-earlier-window", "invalid_successor_relation", {**successor_payload, "window_start": 1_735_685_400, "window_end": 1_735_689_000, "iat": 1_735_685_500, "nbf": 1_735_685_600, "exp": 1_735_688_600}, "invalid", header=base_header, signer=primary, attestor="primary", extra_overrides={"attestor_valid_from": 1_735_685_000})
    successor_case("successor-equal-seq", "invalid_successor_relation", {**successor_payload, "seq": 3}, "invalid")
    successor_case("successor-decreasing-seq", "invalid_successor_relation", {**successor_payload, "seq": 2}, "invalid")
    successor_case("successor-backdated-iat", "invalid_successor_relation", {**base_payload, "seq": 4, "jti": "urn:example:budget-attestation:2", "iat": base_payload["iat"] - 1}, "invalid", header=base_header, signer=primary, attestor="primary")
    successor_case("successor-changed-issuer", "invalid_successor_relation", {**successor_payload, "iss": "urn:example:issuer:2"}, "invalid")
    successor_case("successor-changed-budget", "invalid_successor_relation", {**successor_payload, "budget": "urn:example:budget:2"}, "invalid")
    successor_case("successor-changed-unit", "invalid_successor_relation", {**successor_payload, "unit": "EUR"}, "invalid")
    successor_case("successor-forged-verification-marker", "invalid_facts", successor_payload, "invalid", facts_overrides={"verification": "not_evaluated"})
    successor_case("successor-malformed-facts-digest", "invalid_facts", successor_payload, "invalid", facts_overrides={"digest": b64(b"x" * 31)})
    successor_case("successor-invalid-cryptographic-artifact", "invalid_signature", successor_payload, "not_run", artifact_verdict="invalid", compact_override=tamper_signature(compact(rotated_header, successor_payload, rotated)))
    successor_case("successor-seq-maximum-has-no-successor", "invalid_successor_relation", {**successor_payload, "seq": 5}, "invalid", predecessor={"compact": signed({"seq": MAGNITUDE}), "attestor": "primary"})

    structure_cases = [c for c in cases if c["class"] in STRUCTURE_CLASSES]
    claim_cases = [c for c in cases if c["class"] in CLAIM_CLASSES]
    verification_cases = [c for c in cases if c["class"] not in STRUCTURE_CLASSES | CLAIM_CLASSES]
    ids = [c["id"] for c in cases] + [c["id"] for c in headroom_cases + equivocation_cases + grant_digest_cases + successor_cases]
    assert len(ids) == len(set(ids)), "duplicate case id"
    files = {
        "attestation-structure-cases.json": structure_cases,
        "attestation-claim-cases.json": claim_cases,
        "attestation-verification-cases.json": verification_cases,
        "headroom-cases.json": headroom_cases,
        "equivocation-cases.json": equivocation_cases,
        "grant-digest-cases.json": grant_digest_cases,
        "successor-cases.json": successor_cases,
    }
    for name, value in files.items():
        json_file(OUT / name, value)
    indexed_paths = ["profile.json"] + list(files)
    for name in indexed_paths:
        size = (OUT / name).stat().st_size
        if size > 65_536:
            raise RuntimeError(f"{name} exceeds corpus-loader json_bytes: {size}")
    index = {
        "profile": PROFILE,
        "revision": REVISION,
        "attestation_cases": len(cases),
        "headroom_cases": len(headroom_cases),
        "equivocation_cases": len(equivocation_cases),
        "grant_digest_cases": len(grant_digest_cases),
        "successor_cases": len(successor_cases),
        "files": [{"path": path, "sha256": hashlib.sha256((OUT / path).read_bytes()).hexdigest()} for path in indexed_paths],
        "private_material_tracked": False,
    }
    json_file(OUT / "index.json", index)
    print(json.dumps({"attestation_cases": len(cases), "structure": len(structure_cases), "claim": len(claim_cases), "verification": len(verification_cases), "headroom_cases": len(headroom_cases), "equivocation_cases": len(equivocation_cases), "grant_digest_cases": len(grant_digest_cases), "successor_cases": len(successor_cases), "index_sha256": hashlib.sha256((OUT / "index.json").read_bytes()).hexdigest(), "sizes": {p: (OUT / p).stat().st_size for p in indexed_paths}, "baseline_compact_bytes": len(baseline)}, sort_keys=True))


if __name__ == "__main__":
    main()
