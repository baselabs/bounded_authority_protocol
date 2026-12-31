"""Detached artifact proof tests using real ephemeral Ed25519 signatures."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bounded_authority_verifier import (
    Bounds,
    InvalidError,
    JInt,
    JObject,
    Ok,
    SigningInput,
    base64url_decode,
    base64url_encode,
    bounds_new,
    decode_assertion,
    decode_attestation,
    decode_budget_window,
    decode_response,
    json_decode,
    jwk_from_public_key,
    thumbprint,
    v2,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT
from corpus_support import observe_imports

PREFIX = b"BAP-ARTIFACT-PROOF\x00ARTIFACT\x00"
INVOCATION = "ab73d6ad-c465-449a-a0ba-acd79bab6231"


def unwrap(result: Any) -> Any:
    assert isinstance(result, Ok), result
    return result.value


def public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(input_: SigningInput, key: Ed25519PrivateKey) -> bytes:
    return key.sign(input_.protected_segment + b"." + input_.payload_segment)


def signed(
    *,
    skew: int = 0,
    age: int = 300,
    nonce: str | None = None,
    proof_iat: int = 1000,
    grant_iat: int = 900,
    grant_nbf: int = 900,
    grant_exp: int = 2000,
    selectors: Any = ("all",),
) -> tuple[bytes, bytes, Any, Any, Ed25519PrivateKey]:
    issuer = Ed25519PrivateKey.generate()
    holder = Ed25519PrivateKey.generate()
    args = JObject({"amount": JInt(7)})
    grant = v2.GrantProducer(
        "issuer-key",
        "urn:issuer",
        "grant-1",
        ("urn:receiver",),
        grant_iat,
        grant_nbf,
        grant_exp,
        _unwrap(thumbprint(_unwrap(jwk_from_public_key(public(holder))))),
        (v2.OperationInput("process", selectors),),
    )
    grant_input = unwrap(v2.grant_signing_input(grant))
    compact = unwrap(v2.assemble_compact(grant_input, sign(grant_input, issuer)))
    digest = unwrap(artifact.artifact_digest(b"the received artifact"))
    proof = artifact.DetachedArtifactProof(
        holder_public_key=public(holder),
        proof_id="proof-1",
        issued_at=proof_iat,
        nonce=nonce,
        invocation_id=INVOCATION,
        operation="process",
        grant_compact=compact,
        cast_arguments=args,
        artifact_digest=digest,
        artifact_format="tool-call-json",
    )
    expected = artifact.ExpectedArtifact(
        trusted_issuer=v2.TrustedIssuer("issuer-key", public(issuer)),
        issuer="urn:issuer",
        audience="urn:receiver",
        invocation_id=INVOCATION,
        operation="process",
        cast_arguments=args,
        artifact_digest=digest,
        artifact_format="tool-call-json",
        evaluation_time=1000,
        clock_skew=skew,
        proof_max_age=age,
        nonce=v2.NonceNotRequired() if nonce is None else v2.NonceRequired(nonce),
    )
    si = unwrap(artifact.proof_signing_input(proof))
    wire = unwrap(artifact.assemble_compact(si, sign(si, holder)))
    return compact, wire, expected, proof, holder


def resign(wire: bytes, key: Ed25519PrivateKey, *, claims: Any = None, header: Any = None) -> bytes:
    protected, payload, _ = wire.split(b".")
    if header is not None:
        protected = _unwrap(base64url_encode(json.dumps(header, separators=(",", ":")).encode()))
    if claims is not None:
        payload = _unwrap(base64url_encode(json.dumps(claims, separators=(",", ":")).encode()))
    message = protected + b"." + payload
    return message + b"." + _unwrap(base64url_encode(key.sign(message)))


def test_whole_and_incremental_digests_and_tightening() -> None:
    assert artifact.ARTIFACT_PROFILE == "bap-application-proof/detached-artifact"
    assert artifact.ARTIFACT_TYP == "ba+artifact-proof"
    assert _unwrap(_unwrap(bounds_new({"artifact_bytes": 1})).resolve("artifact_bytes")) == 1
    assert (
        _unwrap(_unwrap(bounds_new({"artifact_bytes": 1073741824})).resolve("artifact_bytes"))
        == 1073741824
    )
    for value in (0, 1073741825, True):
        with pytest.raises(InvalidError):
            _unwrap(bounds_new({"artifact_bytes": value}))
    for size in (1, 7, 16, 31):
        data = bytes(i % 251 for i in range(size))
        expected = hashlib.sha256(PREFIX + data).digest()
        bounds = _unwrap(bounds_new({"artifact_bytes": size}))
        assert unwrap(artifact.artifact_digest(data, bounds)) == expected
        for split in (1, 7, size):
            digester = unwrap(artifact.artifact_digester(bounds))
            assert unwrap(digester.update(b"")) is None
            for start in range(0, size, split):
                assert unwrap(digester.update(data[start : start + split])) is None
            assert unwrap(digester.digest()) == expected
            assert unwrap(digester.digest()) == expected
        assert not artifact.artifact_digest(data + b"x", bounds).is_ok
    assert not artifact.artifact_digest(b"").is_ok
    assert not unwrap(artifact.artifact_digester()).digest().is_ok
    digester = unwrap(artifact.artifact_digester(_unwrap(bounds_new({"artifact_bytes": 1}))))
    assert unwrap(digester.update(b"a")) is None
    assert not digester.update(b"b").is_ok
    assert unwrap(digester.digest()) == hashlib.sha256(PREFIX + b"a").digest()
    for forged in (Bounds({"artifact_bytes": 0}), Bounds({"artifact_bytes": 1073741825})):
        assert not artifact.artifact_digest(b"a", forged).is_ok
        assert not artifact.artifact_digester(forged).is_ok


def test_over_bound_input_does_not_reach_hash_backend() -> None:
    calls = 0

    def profile(_frame: Any, event: str, arg: Any) -> None:
        nonlocal calls
        if (
            event == "c_call"
            and getattr(arg, "__name__", None) == "update"
            and type(getattr(arg, "__self__", None)).__module__ == "_hashlib"
        ):
            calls += 1

    bounds = _unwrap(bounds_new({"artifact_bytes": 1}))
    digester = unwrap(artifact.artifact_digester(bounds))
    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        assert not artifact.artifact_digest(b"ab", bounds).is_ok
        assert not digester.update(b"ab").is_ok
    finally:
        sys.setprofile(previous)
    assert calls == 0
    sys.setprofile(profile)
    try:
        assert digester.update(b"a").is_ok
    finally:
        sys.setprofile(previous)
    assert calls == 1  # The same instrument sees an allowed backend update.


def test_real_envelope_facts_and_exact_producer_bytes() -> None:
    grant, wire, expected, proof, holder = signed()
    value = unwrap(artifact.check_envelope(grant, wire, expected))
    assert value.version == 2 and value.authorization == "not_evaluated"
    assert value.issued_at == 900 and value.not_before == 900 and value.expires_at == 2000
    assert value.artifact_digest == proof.artifact_digest
    assert value.artifact_format == proof.artifact_format
    assert {name.removeprefix("_") for name in type(value).__slots__} == {
        "version",
        "issuer",
        "grant_id",
        "issuer_key_fingerprint",
        "holder_thumbprint",
        "matched_audience",
        "issued_at",
        "not_before",
        "expires_at",
        "authorization",
        "proof_id",
        "invocation_id",
        "operation",
        "grant_hash",
        "request_hash",
        "proof_issued_at",
        "artifact_digest",
        "artifact_format",
    }
    decoded = unwrap(artifact.decode_proof(wire))
    assert (
        decoded.verification == "not_evaluated" and decoded.artifact_digest == proof.artifact_digest
    )
    si = unwrap(artifact.proof_signing_input(proof))
    assert si.kind == "detached_artifact_proof"
    assert unwrap(artifact.assemble_compact(si, sign(si, holder))) == wire
    assert json.loads(_unwrap(base64url_decode(si.protected_segment)))["typ"] == "ba+artifact-proof"
    payload = json.loads(_unwrap(base64url_decode(si.payload_segment)))
    assert set(payload) == {
        "v",
        "jti",
        "iat",
        "ba_inv",
        "ba_op",
        "ath",
        "ba_req",
        "ba_art",
        "ba_art_f",
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("artifact_digest", hashlib.sha256(b"changed artifact").digest()),
        ("artifact_format", "changed-format"),
        ("invocation_id", "cb73d6ad-c465-449a-a0ba-acd79bab6231"),
        ("operation", "other"),
        ("cast_arguments", JObject({"amount": JInt(8)})),
        ("issuer", "urn:other"),
        ("audience", "urn:other"),
        ("artifact_digest", bytes(32)),
        ("artifact_digest", b"x" * 31),
        ("artifact_format", ""),
        ("artifact_format", "é"),
        ("artifact_format", "x" * 129),
        ("evaluation_time", True),
        ("clock_skew", True),
        ("proof_max_age", 0),
        ("nonce", v2.NonceRequired("unexpected")),
    ],
)
def test_host_context_bindings_and_malformed_context(field: str, value: Any) -> None:
    grant, wire, expected, _, _ = signed()
    assert not artifact.check_envelope(grant, wire, replace(expected, **{field: value})).is_ok


@pytest.mark.parametrize("skew", [0, 60])
@pytest.mark.parametrize("age", [1, 300])
def test_exact_inherited_time_edges(skew: int, age: int) -> None:
    for nonce in (None, "challenge"):
        for valid, value in (
            (True, 1000 - age - skew),
            (False, 999 - age - skew),
            (True, 1000 + skew),
            (False, 1001 + skew),
        ):
            grant, proof, expected, _, _ = signed(skew=skew, age=age, nonce=nonce, proof_iat=value)
            assert artifact.check_envelope(grant, proof, expected).is_ok == valid
        for field in ("grant_iat", "grant_nbf"):
            for valid, value in ((True, 1000 + skew), (False, 1001 + skew)):
                grant, proof, expected, _, _ = signed(
                    skew=skew, age=age, nonce=nonce, **{field: value}
                )
                assert artifact.check_envelope(grant, proof, expected).is_ok == valid
        for valid, value in ((True, 1001 - skew), (False, 1000 - skew)):
            grant, proof, expected, _, _ = signed(skew=skew, age=age, nonce=nonce, grant_exp=value)
            assert artifact.check_envelope(grant, proof, expected).is_ok == valid


def test_nonce_selector_holder_signature_and_grant_rejection() -> None:
    grant, wire, expected, proof, holder = signed(nonce="challenge")
    assert artifact.check_envelope(grant, wire, expected).is_ok
    for nonce in (v2.NonceRequired("other"), v2.NonceNotRequired()):
        assert not artifact.check_envelope(grant, wire, replace(expected, nonce=nonce)).is_ok
    denied = ({"kind": "equals", "path": ["amount"], "value": JInt(8)},)
    grant2, proof2, expected2, _, _ = signed(selectors=denied)
    assert not artifact.check_envelope(grant2, proof2, expected2).is_ok
    _, other_proof, _, _, _ = signed()
    assert not artifact.check_envelope(grant, other_proof, expected).is_ok
    tampered = wire[:-1] + (b"A" if wire[-1:] != b"A" else b"B")
    assert not artifact.check_envelope(grant, tampered, expected).is_ok
    header = json.loads(_unwrap(base64url_decode(wire.split(b".")[0])))
    header["jwk"]["x"] = _unwrap(base64url_encode(public(Ed25519PrivateKey.generate()))).decode()
    assert not artifact.check_envelope(grant, resign(wire, holder, header=header), expected).is_ok
    assert not artifact.check_envelope(
        grant,
        wire,
        replace(
            expected,
            trusted_issuer=v2.TrustedIssuer("issuer-key", public(Ed25519PrivateKey.generate())),
        ),
    ).is_ok
    assert not artifact.proof_signing_input(replace(proof, holder_public_key=bytes(32))).is_ok


def test_closed_claims_nonzero_and_assembly_canonicality() -> None:
    grant, wire, expected, proof, holder = signed()
    original = json.loads(_unwrap(base64url_decode(wire.split(b".")[1])))
    for key, value in (
        ("ba_art", _unwrap(base64url_encode(bytes(32))).decode()),
        ("ba_art", _unwrap(base64url_encode(b"x" * 31)).decode()),
        ("ba_art", _unwrap(base64url_encode(b"x" * 33)).decode()),
        ("ba_art", original["ba_art"] + "="),
        ("ba_art_f", ""),
        ("ba_art_f", "é"),
        ("htm", "POST"),
        ("htu", "https://example.test"),
        ("v", 1),
    ):
        mutated = resign(wire, holder, claims={**original, key: value})
        assert not artifact.decode_proof(mutated).is_ok, key
        assert not artifact.check_envelope(grant, mutated, expected).is_ok, key
    for key in original:
        values = dict(original)
        del values[key]
        assert not artifact.decode_proof(resign(wire, holder, claims=values)).is_ok, key
    for digest in (bytes(32), b"x" * 31, b"x" * 33):
        assert not artifact.proof_signing_input(replace(proof, artifact_digest=digest)).is_ok
    si = unwrap(artifact.proof_signing_input(proof))
    signature = sign(si, holder)
    assert not artifact.assemble_compact(replace(si, kind="proof"), signature).is_ok
    assert not artifact.assemble_compact(replace(si, payload_segment=b"e30"), signature).is_ok
    assert not artifact.assemble_compact(
        si,
        signature[:32] + (2**252 + 27742317777372353535851937790883648493).to_bytes(32, "little"),
    ).is_ok
    assert not artifact.assemble_compact(si, bytes(32) + signature[32:]).is_ok
    assert not artifact.assemble_compact(
        si, signature, _unwrap(bounds_new({"compact_bytes": len(wire) - 1}))
    ).is_ok
    assert not artifact.decode_proof(wire, _unwrap(bounds_new({"operation_bytes": 5}))).is_ok


@pytest.mark.parametrize(
    "typ",
    [
        "dpop+jwt",
        "ba+loopback-proof",
        "ba+cap",
        "ba+signed-response",
        "ba+budget-window",
        "ba+role-attestation",
        "ba+content-assertion",
        "ba+chain-anchor",
        "ba+key-transition",
        "ba+artifact-proof-es256",
    ],
)
def test_resigned_foreign_type_is_rejected(typ: str) -> None:
    grant, wire, expected, _, holder = signed()
    header = json.loads(_unwrap(base64url_decode(wire.split(b".")[0])))
    header["typ"] = typ
    changed = resign(wire, holder, header=header)
    assert not artifact.decode_proof(changed).is_ok
    assert not artifact.check_envelope(grant, changed, expected).is_ok


@pytest.mark.parametrize("runner_name", ["run", "run_v2", "run_v3"])
def test_existing_major_compact_surfaces_reject_artifact_with_valid_controls(
    runner_name: str,
) -> None:
    import importlib.util

    runner_path = Path(__file__).parent / "conformance" / f"{runner_name}.py"
    spec = importlib.util.spec_from_file_location(f"artifact_cross_{runner_name}", runner_path)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    _, cases, raws = runner.load_corpus()
    grant, artifact_wire, expected, _, _ = signed()
    assert artifact.check_envelope(grant, artifact_wire, expected).is_ok
    surfaces = (
        "decode_grant",
        "decode_proof",
        "untrusted_key_locator",
        "verify_grant",
        "check_envelope",
        "verify_historical_anchor",
        "verify_key_transition",
        "verify_anchored_export",
    )
    for surface in surfaces:
        case = next(
            case
            for case in cases
            if case["surface"] == surface and case["expected"]["verdict"] == "valid"
        )
        control = case["input"]
        assert runner.compare_verdict(case["expected"], runner.dispatch(surface, control, raws)), (
            runner_name,
            surface,
            "control",
        )
        fields_to_replace = ("grant", "proof") if surface == "check_envelope" else ("compact",)
        if surface == "verify_anchored_export":
            fields_to_replace = ("chunks",)
        for field in fields_to_replace:
            changed = {
                **control,
                field: [_unwrap(base64url_encode(artifact_wire)).decode()]
                if field == "chunks"
                else artifact_wire.decode(),
            }
            assert runner.dispatch(surface, changed, raws) is runner.INVALID, (
                runner_name,
                surface,
                field,
            )


def test_existing_loopback_verifier_and_decoder_reject_artifact_with_valid_controls() -> None:
    from bounded_authority_verifier import v1

    profile = json.loads((ROOT.parent / "local-loopback-http/v1/profile.json").read_text())
    issuer, request, proof = profile["issuer"], profile["request"], profile["proofs"]["ipv4"]
    expected = v1.ExpectedRequest(
        trusted_issuer=v1.TrustedIssuer(
            issuer["key_id"], _unwrap(base64url_decode(issuer["public_key"].encode()))
        ),
        issuer=issuer["issuer"],
        audience=issuer["audience"],
        method=request["method"],
        target_uri=proof["target_uri"],
        invocation_id=request["invocation_id"],
        operation=request["operation"],
        cast_arguments=_unwrap(json_decode(json.dumps(request["cast_arguments"]).encode())),
        evaluation_time=request["evaluation_time"],
        clock_skew=request["clock_skew"],
        proof_max_age=request["proof_max_age"],
        nonce=v1.NonceRequired(proof["nonce"]),
    )
    grant, proof_wire = profile["grant_compact"].encode(), proof["compact"].encode()
    assert v1.decode_local_loopback_http_proof(proof_wire).is_ok
    assert v1.check_local_loopback_http_envelope(grant, proof_wire, expected).is_ok
    artifact_grant, artifact_wire, artifact_expected, _, _ = signed()
    assert artifact.check_envelope(artifact_grant, artifact_wire, artifact_expected).is_ok
    assert not v1.decode_local_loopback_http_proof(artifact_wire).is_ok
    assert not v1.check_local_loopback_http_envelope(grant, artifact_wire, expected).is_ok
    assert not v1.check_local_loopback_http_envelope(artifact_wire, proof_wire, expected).is_ok


def test_public_api_refuses_wrong_runtime_shapes() -> None:
    grant, wire, expected, proof, _ = signed()
    assert not artifact.artifact_digest(bytearray(b"x")).is_ok
    assert not artifact.artifact_digester({}).is_ok
    assert not artifact.proof_signing_input({}).is_ok
    assert not artifact.decode_proof("compact").is_ok
    assert not artifact.check_envelope(grant, wire, {}).is_ok
    assert not artifact.proof_signing_input(replace(proof, issued_at=True)).is_ok
    assert not artifact.check_envelope(grant, wire, replace(expected, bounds={})).is_ok
    assert not unwrap(artifact.artifact_digester()).update(bytearray(b"x")).is_ok


@pytest.mark.parametrize("profile", ("detached_artifact", "permission_answer"))
def test_proof_assemblers_refuse_grant_signing_inputs(profile: str) -> None:
    import importlib

    from bounded_authority_verifier import Err, SigningInput

    grant, _, _, _, _ = signed()
    protected, payload, encoded_signature = grant.split(b".")
    signing = SigningInput("grant", protected, payload)
    signature = _unwrap(base64url_decode(encoded_signature))
    assert unwrap(v2.assemble_compact(signing, signature)) == grant
    module = importlib.import_module("bounded_authority_verifier." + profile)
    assert isinstance(module.assemble_compact(signing, signature), Err)


ROOT = CORPUS_ROOT / "application-profiles/detached-artifact"
CERTIFIED_INDEX_SHA256 = "537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3"


def test_certified_corpus() -> None:
    from corpus_support import CorpusRun

    execution = CorpusRun(ROOT, CERTIFIED_INDEX_SHA256)
    declaring = {case["id"]: path for path, case in execution.cases}
    raw = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == CERTIFIED_INDEX_SHA256
    index = json.loads(raw)
    assert index["profile"] == artifact.ARTIFACT_PROFILE
    assert index["revision"] == 1 and index["private_material_tracked"] is False
    for entry in index["files"]:
        assert hashlib.sha256((ROOT / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]
    produced = 0
    profile = json.loads((ROOT / "profile.json").read_text())
    cases = [
        case
        for name in ("proof-cases.json", "proof-edge-cases.json")
        for case in json.loads((ROOT / name).read_text())
    ]
    assert len(cases) == index["proof_cases"] == 112
    with observe_imports(v2, major=2) as imported:
        for case in cases:
            values = {**profile["expected"], **case.get("expected_overrides", {})}
            try:
                bounds = _unwrap(bounds_new(case.get("bounds", {})))
            except InvalidError:
                execution.record(
                    case["id"], {"decode": "invalid", "verify": "invalid"}, declaring[case["id"]]
                )
                assert case["expected"] == {"decode": "invalid", "verify": "invalid"}
                continue
            nonce = values["nonce"]
            expected = artifact.ExpectedArtifact(
                trusted_issuer=v2.TrustedIssuer(
                    profile["issuer"]["key_id"],
                    _unwrap(base64url_decode(profile["issuer"]["public_key"].encode())),
                ),
                issuer=values["issuer"],
                audience=values["audience"],
                invocation_id=values["invocation_id"],
                operation=values["operation"],
                cast_arguments=_unwrap(json_decode(json.dumps(values["cast_arguments"]).encode())),
                artifact_digest=_unwrap(base64url_decode(values["artifact_digest"].encode())),
                artifact_format=values["artifact_format"],
                evaluation_time=values["evaluation_time"],
                clock_skew=values["clock_skew"],
                proof_max_age=values["proof_max_age"],
                nonce=v2.NonceNotRequired() if nonce is None else v2.NonceRequired(nonce),
                bounds=bounds,
            )
            wire = case["compact"].encode()
            grant = case.get("grant_compact", profile["grant_compact"]).encode()
            decoded = artifact.decode_proof(wire, bounds)
            assert decoded.is_ok == (case["expected"]["decode"] == "valid"), case["id"]
            verified = artifact.check_envelope(grant, wire, expected)
            execution.record(
                case["id"],
                {
                    "decode": "valid" if decoded.is_ok else "invalid",
                    "verify": "valid" if verified.is_ok else "invalid",
                },
                declaring[case["id"]],
            )
            assert verified.is_ok == (case["expected"]["verify"] == "valid"), case["id"]
            if verified.is_ok:
                protected, payload, signature = wire.split(b".")
                header = json.loads(_unwrap(base64url_decode(protected)))
                claims = json.loads(_unwrap(base64url_decode(payload)))
                proof = artifact.DetachedArtifactProof(
                    holder_public_key=_unwrap(base64url_decode(header["jwk"]["x"].encode())),
                    proof_id=claims["jti"],
                    issued_at=claims["iat"],
                    nonce=claims.get("nonce"),
                    invocation_id=values["invocation_id"],
                    operation=values["operation"],
                    grant_compact=grant,
                    cast_arguments=expected.cast_arguments,
                    artifact_digest=expected.artifact_digest,
                    artifact_format=expected.artifact_format,
                )
                signing = unwrap(artifact.proof_signing_input(proof, bounds))
                assert (signing.protected_segment, signing.payload_segment) == (
                    protected,
                    payload,
                ), case["id"]
                assert (
                    unwrap(
                        artifact.assemble_compact(
                            signing, _unwrap(base64url_decode(signature)), bounds
                        )
                    )
                    == wire
                ), case["id"]
                produced += 1
    assert produced > 0
    assert imported == set(index["public_key_fingerprints"])
    cases = json.loads((ROOT / "digest-cases.json").read_text())
    assert len(cases) == index["digest_cases"] == 6
    for case in cases:
        try:
            bounds = _unwrap(bounds_new(case["input"].get("bounds", {})))
        except InvalidError:
            execution.record(case["id"], {"verdict": "invalid"}, "digest-cases.json")
            assert case["expected"]["verdict"] == "invalid"
            continue
        data = base64.urlsafe_b64decode(
            case["input"]["artifact_base64"] + "=" * (-len(case["input"]["artifact_base64"]) % 4)
        )
        result = artifact.artifact_digest(data, bounds)
        actual = {"verdict": "valid" if result.is_ok else "invalid"}
        if result.is_ok:
            actual["digest"] = base64.urlsafe_b64encode(result.value).rstrip(b"=").decode()
        execution.record(case["id"], actual, "digest-cases.json")
        assert result.is_ok == (case["expected"]["verdict"] == "valid"), case["id"]
        if result.is_ok:
            assert result.value == _unwrap(base64url_decode(case["expected"]["digest"].encode())), (
                case["id"]
            )

    execution.finish()


def test_generated_compiled_maximum_without_an_artifact_sized_copy() -> None:
    chunk = bytes(i % 251 for i in range(1048576))
    digester = unwrap(artifact.artifact_digester())
    expected = hashlib.sha256()
    expected.update(PREFIX)
    for _ in range(1024):
        assert digester.update(chunk).is_ok
        expected.update(chunk)
    assert unwrap(digester.digest()) == expected.digest()
    assert not digester.update(b"x").is_ok


def test_noncanonical_base64url_and_duplicate_json_are_refused() -> None:
    grant, wire, expected, _, holder = signed()
    header, payload, _ = wire.split(b".")
    original = _unwrap(base64url_decode(payload))
    duplicate = original[:-1] + b',"v":2}'
    message = header + b"." + _unwrap(base64url_encode(duplicate))
    duplicate_wire = message + b"." + _unwrap(base64url_encode(holder.sign(message)))
    assert not artifact.decode_proof(duplicate_wire).is_ok
    assert not artifact.check_envelope(grant, duplicate_wire, expected).is_ok
    values = json.loads(original)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    digest = values["ba_art"]
    # A raw 32-byte digest has two unused pad bits in its final base64url character.
    values["ba_art"] = digest[:-1] + alphabet[alphabet.index(digest[-1]) | 1]
    changed = resign(wire, holder, claims=values)
    assert not artifact.decode_proof(changed).is_ok
    assert not artifact.check_envelope(grant, changed, expected).is_ok


def test_existing_sibling_verifiers_reject_artifact_with_valid_context_controls() -> None:
    from bounded_authority_verifier import (
        verify_assertion,
        verify_attestation,
        verify_budget_window,
        verify_response,
    )
    from test_budget_window import _cases as budget_cases
    from test_budget_window import _expected as budget_expected
    from test_budget_window import _read as budget_read
    from test_content_assertion import _signed as content_signed
    from test_role_attestation import _signed_attestation
    from test_signed_response import _signed as response_signed

    artifact_grant, artifact_wire, artifact_expected, _, _ = signed()
    assert artifact.check_envelope(artifact_grant, artifact_wire, artifact_expected).is_ok
    content, content_context, _, _ = content_signed()
    response, response_context, _ = response_signed()
    _, _, _, attestation, attestation_context = _signed_attestation()
    budget_case = next(case for case in budget_cases() if case["expected"]["verify"] == "valid")
    budget_context = budget_expected(
        budget_read("profile.json"), budget_case, _unwrap(bounds_new({}))
    )
    controls = (
        (decode_assertion, verify_assertion, content, content_context),
        (decode_response, verify_response, response, response_context),
        (decode_attestation, verify_attestation, attestation, attestation_context),
        (
            decode_budget_window,
            verify_budget_window,
            budget_case["compact"].encode(),
            budget_context,
        ),
    )
    for decoder, verifier, control, context in controls:
        assert decoder(control).is_ok, decoder.__name__
        assert verifier(control, context).is_ok, verifier.__name__
        assert not decoder(artifact_wire).is_ok, decoder.__name__
        assert not verifier(artifact_wire, context).is_ok, verifier.__name__


def test_strict_signature_and_holder_rules_on_the_artifact_entry() -> None:
    grant, wire, expected, _, _ = signed()
    protected, payload, encoded = wire.split(b".")
    signature = _unwrap(base64url_decode(encoded))
    order = 2**252 + 27742317777372353535851937790883648493
    for malformed in (
        bytes(32) + signature[32:],
        (2**255 - 19).to_bytes(32, "little") + signature[32:],
        signature[:32] + order.to_bytes(32, "little"),
    ):
        changed = protected + b"." + payload + b"." + _unwrap(base64url_encode(malformed))
        assert not artifact.check_envelope(grant, changed, expected).is_ok


@pytest.mark.parametrize(
    "limit", ["json_bytes", "decoded_segment_bytes", "encoded_segment_bytes", "compact_bytes"]
)
def test_producer_final_frame_bounds_have_exact_width_controls(limit: str) -> None:
    _, _, _, proof, holder = signed()
    # This proof is larger than the grant and its JWK preimage, so an earlier scan cannot
    # stand in for the final-frame check.
    proof = replace(proof, proof_id="p" * 512, nonce="n" * 512)
    signing = unwrap(artifact.proof_signing_input(proof))
    raw = [
        _unwrap(base64url_decode(segment))
        for segment in (signing.protected_segment, signing.payload_segment)
    ]
    wire = unwrap(artifact.assemble_compact(signing, sign(signing, holder)))
    exact = (
        max(map(len, raw))
        if limit in ("json_bytes", "decoded_segment_bytes")
        else max(len(signing.protected_segment), len(signing.payload_segment))
        if limit == "encoded_segment_bytes"
        else len(wire)
    )
    assert exact > max(len(segment) for segment in proof.grant_compact.split(b"."))
    control = _unwrap(bounds_new({limit: exact}))
    accepted = unwrap(artifact.proof_signing_input(proof, control))
    assert accepted == signing
    assert artifact.decode_proof(
        unwrap(artifact.assemble_compact(accepted, sign(accepted, holder), control)), control
    ).is_ok
    assert not artifact.proof_signing_input(proof, _unwrap(bounds_new({limit: exact - 1}))).is_ok, (
        limit
    )


def test_producer_final_segments_reach_the_real_bounded_json_decoder() -> None:
    _, _, _, proof, _ = signed()
    control = unwrap(artifact.proof_signing_input(proof))
    protected = _unwrap(base64url_decode(control.protected_segment))
    payload = _unwrap(base64url_decode(control.payload_segment))
    bounds = _unwrap(bounds_new({"json_bytes": max(len(protected), len(payload))}))
    seen: list[bytes] = []

    def profile(frame: Any, event: str, _arg: Any) -> None:
        if (
            event == "call"
            and frame.f_code is json_decode.__code__
            and frame.f_locals["bounds"] is bounds
        ):
            seen.append(frame.f_locals["src"])

    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        assert artifact.proof_signing_input(proof, bounds).is_ok
    finally:
        sys.setprofile(previous)
    assert protected in seen and payload in seen


@pytest.mark.parametrize(
    ("limit", "within", "outside"),
    [
        ("integer_magnitude", b"10", b"11"),
        ("integer_magnitude", b"-10", b"-11"),
        ("float_magnitude", b"10.0", b"10.0001"),
        ("float_magnitude", b"-10.0", b"-10.0001"),
        ("float_magnitude", b"10.0", b"10.00000000000000001"),
        ("float_magnitude", b"-10.0", b"-10.00000000000000001"),
        ("float_magnitude", b"1e1", b"1.0001e1"),
        ("float_magnitude", b"-1e1", b"-1.0001e1"),
    ],
)
def test_tightened_raw_number_bound(limit: str, within: bytes, outside: bytes) -> None:
    bounds = _unwrap(bounds_new({limit: 10}))
    _unwrap(json_decode(within, bounds))
    with pytest.raises(InvalidError):
        _unwrap(json_decode(outside, bounds))


def test_real_artifact_timestamps_honor_tightened_raw_integer_bound() -> None:
    grant, proof, expected, *_ = signed()
    assert artifact.check_envelope(grant, proof, expected).is_ok
    bounds = _unwrap(bounds_new({"integer_magnitude": 10}))
    results = {
        "grant": v2.decode_grant(grant, bounds),
        "artifact_proof": artifact.decode_proof(proof, bounds),
        "artifact_envelope": artifact.check_envelope(
            grant, proof, replace(expected, bounds=bounds)
        ),
    }
    accepted = [name for name, result in results.items() if result.is_ok]
    assert accepted == [], "over-bound signed timestamps accepted by: " + ",".join(accepted)


@pytest.mark.parametrize(
    ("limit", "value", "payload"),
    [
        ("integer_magnitude", 9007199254740992, b"9007199254740992"),
        ("float_magnitude", 9007199254740992, b"9007199254740992.0"),
        ("integer_magnitude", 0, b"null"),
        ("float_magnitude", 0, b"null"),
        ("integer_magnitude", -1, b"null"),
        ("integer_magnitude", True, b"null"),
        ("integer_magnitude", 1.5, b"null"),
        ("unknown", 1, b"null"),
        ("digest_bytes", 31, b"null"),
    ],
)
def test_raw_decoder_refuses_forged_bounds(limit: str, value: Any, payload: bytes) -> None:
    # The public class can be constructed without bounds_new; use its real value substrate.
    bounds = Bounds({limit: value})
    with pytest.raises(InvalidError):
        _unwrap(json_decode(payload, bounds))


def test_independent_native_signed_boundaries_all_three_majors() -> None:
    from bounded_authority_verifier import Err, v1, v3

    path = ROOT.with_name("detached-artifact-boundaries.json")
    assert path.is_file() and path.stat().st_size <= 65_536
    raw = path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == "d1a3773c53cd3e4d4ab235c7d2ac77df4f92f37566f3778c9aad88d7daf65577"
    )
    _unwrap(json_decode(raw))  # Enforce actual default metadata ceilings before DTO construction.
    data = json.loads(raw)
    assert set(data) == {"purpose", "revision", "private_material_tracked", "profiles", "cases"}
    assert data["purpose"] == "signed-native-boundary-regressions"
    assert data["revision"] == 1 and data["private_material_tracked"] is False
    assert len(data["profiles"]) == 3 and {p["major"] for p in data["profiles"]} == {1, 2, 3}
    assert len(data["cases"]) == 33
    modules: dict[int, Any] = {1: v1, 2: v2, 3: v3}
    contexts: dict[int, tuple[Any, Any, bytes, bytes]] = {}
    for profile in data["profiles"]:
        assert set(profile) == {"major", "issuer", "expected", "credentials"}
        assert set(profile["issuer"]) == {"key_id", "public_key"}
        assert set(profile["credentials"]) == {"grant", "proof"}
        e = profile["expected"]
        assert set(e) == {
            "issuer",
            "audience",
            "evaluation_time",
            "clock_skew",
            "method",
            "target_uri",
            "invocation_id",
            "operation",
            "cast_arguments",
            "proof_max_age",
            "nonce",
        }
        major = modules[profile["major"]]
        trusted = major.TrustedIssuer(
            profile["issuer"]["key_id"],
            _unwrap(base64url_decode(profile["issuer"]["public_key"].encode())),
        )
        expected = major.ExpectedRequest(
            trusted_issuer=trusted,
            issuer=e["issuer"],
            audience=e["audience"],
            method=e["method"],
            target_uri=e["target_uri"],
            invocation_id=e["invocation_id"],
            operation=e["operation"],
            cast_arguments=_unwrap(json_decode(json.dumps(e["cast_arguments"]).encode())),
            evaluation_time=e["evaluation_time"],
            clock_skew=e["clock_skew"],
            proof_max_age=e["proof_max_age"],
            nonce=major.NonceNotRequired()
            if e["nonce"] is None
            else major.NonceRequired(e["nonce"]),
            bounds=_unwrap(bounds_new({})),
        )
        grant = profile["credentials"]["grant"].encode()
        proof = profile["credentials"]["proof"].encode()
        assert isinstance(major.decode_grant(grant), Ok), "native signed grant positive"
        assert isinstance(major.decode_proof(proof), Ok), "native signed proof positive"
        assert isinstance(major.check_envelope(grant, proof, expected), Ok), (
            "native envelope positive"
        )
        contexts[profile["major"]] = (major, expected, grant, proof)
    seen: set[str] = set()
    valid = invalid = 0
    for case in data["cases"]:
        assert {"id", "major", "surface", "compact", "expected"} <= set(case)
        assert set(case) <= {"id", "major", "surface", "compact", "expected", "proof_compact"}
        assert set(case["expected"]) == {"decode", "verify"}
        assert case["id"] not in seen
        seen.add(case["id"])
        major, expected, grant, proof = contexts[case["major"]]
        compact = case["compact"].encode()
        if case["surface"] == "grant":
            grant = compact
            proof = case.get("proof_compact", proof.decode()).encode()
            decoded = major.decode_grant(compact)
        else:
            assert case["surface"] == "proof" and "proof_compact" not in case
            proof = compact
            decoded = major.decode_proof(compact)
        verified = major.check_envelope(grant, proof, expected)
        for stage, result in (("decode", decoded), ("verify", verified)):
            verdict = case["expected"][stage]
            assert verdict in {"valid", "invalid"}
            assert isinstance(result, Ok) is (verdict == "valid"), (case["id"], stage)
            if verdict == "invalid":
                assert isinstance(result, Err) and str(result.error) == "invalid"
                assert not hasattr(result, "value")
        if isinstance(verified, Ok):
            assert verified.value.authorization == "not_evaluated"
            valid += 1
        else:
            invalid += 1
    assert (len(seen), valid, invalid) == (33, 6, 27)
    print(
        "PYTHON_NATIVE_BOUNDARIES cases=33 valid=6 invalid=27 decode_calls=33 envelope_calls=33 positive_calls=9 compiler_controls=0 constructor_refusals=0"
    )
