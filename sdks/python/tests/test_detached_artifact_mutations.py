"""Source-isolated guard removals using the real hash and Ed25519 backend.

Each mutant changes one guard in a separately loaded runtime/facade pair. It neither
replaces a cryptographic primitive nor edits the installed source tree.
"""

from __future__ import annotations

import ast
import functools
import importlib.util
import json
import sys
import types
from dataclasses import fields, replace
from pathlib import Path
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, InvalidError, _inputs, base64url_decode, v2
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import ROOT, resign, sign, signed, unwrap


def mutant_pair(
    name: str, owner: str, needle: str, replacement: str, *, scope: str | None = None
) -> tuple[Any, Any]:
    # Recovery adds two actual source owners. Load dependency clones first so the facade's
    # direct imports cannot escape a framing/request mutation through the installed package.
    from bounded_authority_verifier import _artifact_framing as framing
    from bounded_authority_verifier import digest as request

    package = "bounded_authority_verifier"
    framing_name = f"_artifact_framing_{name}"
    inputs_name = f"_artifact_inputs_{name}"
    request_name = f"_artifact_request_{name}"
    runtime_name = f"_artifact_runtime_{name}"
    facade_name = f"_artifact_facade_{name}"
    originals = (
        (_inputs, inputs_name, "inputs"),
        (framing, framing_name, "framing"),
        (request, request_name, "request"),
        (v2, runtime_name, "runtime"),
        (artifact, facade_name, "facade"),
    )
    assert owner in {role for _, _, role in originals}, (name, owner)
    modules = []
    for original, short_name, role in originals:
        source = Path(str(original.__file__)).read_text()
        if role == owner:
            target = source
            if scope is not None:
                function = next(
                    n
                    for n in ast.parse(source).body
                    if isinstance(n, ast.FunctionDef) and n.name == scope
                )
                target = ast.get_source_segment(source, function)
                assert target is not None
            assert target.count(needle) == 1, (name, role, target.count(needle))
            source = source.replace(target, target.replace(needle, replacement, 1), 1)
        source = source.replace("from ._artifact_framing import", f"from .{framing_name} import")
        source = source.replace(
            "from ._inputs import _normalize_arg", f"from .{inputs_name} import _normalize_arg"
        )
        source = source.replace("from .digest import", f"from .{request_name} import")
        source = source.replace("from .detached_artifact import", f"from .{facade_name} import")
        source = source.replace("from . import v2", f"from . import {runtime_name} as v2")
        module = types.ModuleType(f"{package}.{short_name}")
        module.__package__ = package
        module.__file__ = str(original.__file__)
        module.__spec__ = importlib.util.spec_from_loader(module.__name__, loader=None)
        sys.modules[module.__name__] = module
        exec(compile(source, f"<{name}:{role}>", "exec"), module.__dict__)
        modules.append(module)
    return modules[-2], modules[-1]


def test_shared_artifact_domain_mutation_reaches_the_real_digest() -> None:
    needle = 'ARTIFACT_PREFIX = b"BAP-ARTIFACT-PROOF\\x00ARTIFACT\\x00"'
    _, control = mutant_pair("domain_control", "framing", needle, needle)
    _, mutated = mutant_pair(
        "artifact_domain",
        "framing",
        needle,
        'ARTIFACT_PREFIX = b"BAP-ARTIFACT-PROOF\\x00ARTIFACT"',
    )
    data = b"real bounded artifact bytes"
    expected = unwrap(artifact.artifact_digest(data))
    assert unwrap(control.artifact_digest(data)) == expected
    assert unwrap(mutated.artifact_digest(data)) != expected


def test_cloned_request_mutation_reaches_the_actual_artifact_verifier() -> None:
    needle = "    projected = _unwrap(typed_project(cast_arguments))"
    runtime, control = mutant_pair("request_control", "request", needle, needle)
    assert verdicts(runtime, control) == baseline()
    runtime, mutated = mutant_pair(
        "request_tag_erasure", "request", needle, "    projected = cast_arguments"
    )
    assert verdicts(runtime, mutated) != baseline()


def context(module: Any, runtime: Any, expected: Any) -> Any:
    values = {field.name: getattr(expected, field.name) for field in fields(expected)}
    values["trusted_issuer"] = runtime.TrustedIssuer(
        expected.trusted_issuer.key_id, expected.trusted_issuer.public_key
    )
    values["nonce"] = (
        runtime.NonceRequired(expected.nonce.value)
        if isinstance(expected.nonce, v2.NonceRequired)
        else runtime.NonceNotRequired()
    )
    return module.ExpectedArtifact(**values)


def verdicts(runtime: Any, module: Any) -> list[bool]:
    profile = json.loads((ROOT / "profile.json").read_text())
    cases = [
        case
        for name in ("proof-cases.json", "proof-edge-cases.json")
        for case in json.loads((ROOT / name).read_text())
    ]
    result: list[bool] = []
    for case in cases:
        from bounded_authority_verifier import bounds_new, json_decode

        try:
            bounds = _unwrap(bounds_new(case.get("bounds", {})))
        except InvalidError:
            continue
        values = {**profile["expected"], **case.get("expected_overrides", {})}
        nonce = values["nonce"]
        expected = module.ExpectedArtifact(
            trusted_issuer=runtime.TrustedIssuer(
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
            nonce=runtime.NonceNotRequired() if nonce is None else runtime.NonceRequired(nonce),
            bounds=bounds,
        )
        wire = case["compact"].encode()
        grant = case.get("grant_compact", profile["grant_compact"]).encode()
        result.extend(
            (
                module.decode_proof(wire, bounds).is_ok,
                module.check_envelope(grant, wire, expected).is_ok,
            )
        )

    grant, wire, expected, proof, holder = signed()
    expected = context(module, runtime, expected)
    proof = module.DetachedArtifactProof(
        **{field.name: getattr(proof, field.name) for field in fields(proof)}
    )
    si = unwrap(module.proof_signing_input(proof))
    signature = sign(si, holder)
    result.extend(
        (
            module.proof_signing_input(replace(proof, artifact_digest=bytes(32))).is_ok,
            module.assemble_compact(replace(si, kind="proof"), signature).is_ok,
            module.assemble_compact(si, bytes(32) + signature[32:]).is_ok,
            module.assemble_compact(
                runtime.SigningInput("grant", *grant.split(b".")[:2]), signature
            ).is_ok,
            module.artifact_digest(b"aa", Bounds({"artifact_bytes": 1})).is_ok,
        )
    )
    long_proof = replace(proof, proof_id="p" * 512, nonce="n" * 512)
    long_input = unwrap(module.proof_signing_input(long_proof))
    raw_max = max(
        len(_unwrap(base64url_decode(segment)))
        for segment in (long_input.protected_segment, long_input.payload_segment)
    )
    encoded_max = max(len(long_input.protected_segment), len(long_input.payload_segment))
    compact_max = len(long_input.protected_segment) + len(long_input.payload_segment) + 88
    for limit, exact in (
        ("json_bytes", raw_max),
        ("decoded_segment_bytes", raw_max),
        ("encoded_segment_bytes", encoded_max),
        ("compact_bytes", compact_max),
    ):
        result.append(module.proof_signing_input(long_proof, Bounds({limit: exact - 1})).is_ok)
    for digest in (bytes(32), b"a" * 31):
        try:
            module._require_artifact_digest(digest)
            result.append(True)
        except InvalidError:
            result.append(False)
    # Compact assembly now independently gates signature bytes. Exercise this guard
    # directly as well, so removing it remains observable beside that second gate.
    try:
        module._require_canonical_signature(
            bytes(32) + signature[32:], holder.public_key().public_bytes_raw()
        )
        result.append(True)
    except InvalidError:
        result.append(False)
    result.append(
        module.check_envelope(
            grant,
            wire,
            replace(expected, cast_arguments=runtime.JObject({"amount": runtime.JInt(8)})),
        ).is_ok
    )
    original = json.loads(_unwrap(base64url_decode(wire.split(b".")[1])))
    changed_grant = resign(wire, holder, claims={**original, "ath": "B" * 42 + "A"})
    result.append(module.check_envelope(grant, changed_grant, expected).is_ok)
    all_zero = resign(wire, holder, claims={**original, "ba_art": "A" * 43})
    result.append(
        module.check_envelope(grant, all_zero, replace(expected, artifact_digest=bytes(32))).is_ok
    )
    grant2, proof2, expected2, _, _ = signed(
        selectors=({"kind": "equals", "path": ["amount"], "value": runtime.JInt(8)},)
    )
    result.append(module.check_envelope(grant2, proof2, context(module, runtime, expected2)).is_ok)
    return result


@functools.lru_cache(maxsize=1)
def baseline() -> list[bool]:
    return verdicts(v2, artifact)


MUTATIONS = [
    ("producer_json", "facade", "        _unwrap(json_decode(raw, bounds))", "        pass"),
    (
        "producer_decoded",
        "facade",
        'raw = _unwrap(\n            base64url_decode(segment, _unwrap(bounds_resolve(bounds, "decoded_segment_bytes")))\n        )',
        "raw = _unwrap(base64url_decode(segment))",
    ),
    (
        "producer_encoded",
        "facade",
        'if len(segment) > _unwrap(bounds_resolve(bounds, "encoded_segment_bytes")):',
        "if False:",
    ),
    (
        "producer_compact",
        "facade",
        'if compact_bytes > _unwrap(bounds_resolve(bounds, "compact_bytes")):',
        "if False:",
    ),
    (
        "artifact_binding",
        "runtime",
        "if not _bytes_equal(asserted_digest, artifact_expected.artifact_digest):",
        "if False:",
    ),
    (
        "format_binding",
        "runtime",
        "if asserted_format != artifact_expected.artifact_format:",
        "if False:",
    ),
    ("claim_nonzero", "runtime", "if _bytes_equal(raw, DEFAULT_HASH):", "if False:"),
    (
        "context_and_producer_nonzero",
        "facade",
        "if len(value) != 32 or v2._bytes_equal(value, _ZERO_DIGEST):",
        "if len(value) != 32:",
    ),
    (
        "digest_width",
        "facade",
        "if len(value) != 32 or v2._bytes_equal(value, _ZERO_DIGEST):",
        "if v2._bytes_equal(value, _ZERO_DIGEST):",
    ),
    (
        "proof_type",
        "runtime",
        '    _require_string_lit(h, "typ", _proof_typ(profile), "proof header typ")',
        "    pass",
    ),
    (
        "request_binding",
        "runtime",
        "if not isinstance(pp_ba_req, JString) or _unwrap(utf8_str(pp_ba_req.v)) != ba_req_b64:",
        "if False:",
    ),
    (
        "grant_binding",
        "runtime",
        "if not isinstance(pp_ath, JString) or _unwrap(utf8_str(pp_ath.v)) != ath_b64:",
        "if False:",
    ),
    (
        "proof_lower",
        "runtime",
        "if not (piat >= expected.evaluation_time - expected.proof_max_age - expected.clock_skew):",
        "if False:",
    ),
    (
        "proof_upper",
        "runtime",
        "if not (piat <= expected.evaluation_time + expected.clock_skew):",
        "if False:",
    ),
    (
        "grant_iat",
        "runtime",
        "if not (giat <= expected.evaluation_time + expected.clock_skew):",
        "if False:",
    ),
    (
        "grant_nbf",
        "runtime",
        "if not (gnbf <= expected.evaluation_time + expected.clock_skew):",
        "if False:",
    ),
    (
        "grant_exp",
        "runtime",
        "if not (gexp > expected.evaluation_time - expected.clock_skew):",
        "if False:",
    ),
    ("nonce_absent", "runtime", "if pp_nonce is not None:", "if False:"),
    (
        "nonce_match",
        "runtime",
        '            _fail("check_envelope: nonce mismatch")',
        "            pass",
    ),
    (
        "proof_signature",
        "runtime",
        "if not _ed25519_verify(pseg.signing_input, pseg.signature, hkey):",
        "if False:",
    ),
    (
        "assembly_kind",
        "runtime",
        'if profile == "detached_artifact" and input_.kind != "detached_artifact_proof":',
        "if False:",
    ),
    ("assembly_signature", "facade", "if not _strict_gate(signature, public_key):", "if False:"),
    (
        "selector",
        "runtime",
        "if not _unwrap(selector_matches(sel, expected.cast_arguments)):",
        "if False:",
    ),
]


def test_source_isolated_control_matches_actual_runtime() -> None:
    runtime, facade = mutant_pair(
        "control",
        "facade",
        'ARTIFACT_TYP = "ba+artifact-proof"',
        'ARTIFACT_TYP = "ba+artifact-proof"',
    )
    assert verdicts(runtime, facade) == baseline()


@pytest.mark.parametrize(("name", "owner", "needle", "replacement"), MUTATIONS)
def test_guard_mutation_is_killed(name: str, owner: str, needle: str, replacement: str) -> None:
    runtime, facade = mutant_pair(name, owner, needle, replacement)
    assert verdicts(runtime, facade) != baseline(), name


def test_moving_bound_check_after_hash_is_detected() -> None:
    needle = """            if self._count + len(chunk) > limit:
                _fail("artifact update: byte bound")
            self._hash.update(chunk)"""
    replacement = """            self._hash.update(chunk)
            if self._count + len(chunk) > limit:
                _fail("artifact update: byte bound")"""
    _, facade = mutant_pair("hash_before_bound", "facade", needle, replacement)
    calls = 0

    def profile(_frame: Any, event: str, arg: Any) -> None:
        nonlocal calls
        if (
            event == "c_call"
            and getattr(arg, "__name__", None) == "update"
            and type(getattr(arg, "__self__", None)).__module__ == "_hashlib"
        ):
            calls += 1

    digester = unwrap(facade.artifact_digester(Bounds({"artifact_bytes": 1})))
    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        assert not digester.update(b"aa").is_ok
    finally:
        sys.setprofile(previous)
    assert calls == 1  # The unmutated API test requires zero for this refused input.


def test_removing_whole_precheck_is_detected_before_hashing() -> None:
    needle = 'if not 0 < len(artifact) <= _unwrap(bounds_resolve(b, "artifact_bytes")):'
    _, facade = mutant_pair("whole_precheck", "facade", needle, "if False:")
    calls = 0

    def profile(_frame: Any, event: str, arg: Any) -> None:
        nonlocal calls
        if (
            event == "c_call"
            and getattr(arg, "__name__", None) == "update"
            and type(getattr(arg, "__self__", None)).__module__ == "_hashlib"
        ):
            calls += 1

    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        assert not facade.artifact_digest(b"aa", Bounds({"artifact_bytes": 1})).is_ok
    finally:
        sys.setprofile(previous)
    assert calls == 1  # The mutated whole path hashes the prefix before rejecting.


@pytest.mark.parametrize(
    ("limit", "within", "outside", "compiled_maximum"),
    [
        ("integer_magnitude", b"10", b"11", "MAX_INT"),
        ("float_magnitude", b"10.0", b"10.00000000000000001", "MAX_FLOAT"),
    ],
)
def test_raw_numeric_guard_mutation_is_killed(
    limit: str, within: bytes, outside: bytes, compiled_maximum: str
) -> None:
    from bounded_authority_verifier import json_alg
    from test_detached_artifact import test_tightened_raw_number_bound as probe

    source = Path(str(json_alg.__file__)).read_text()
    needle = f'bounds_resolve(ctx.bounds, "{limit}")'
    assert source.count(needle) == 1
    name = f"bounded_authority_verifier._artifact_numeric_{limit}"
    try:
        for mutated in (False, True):
            module = types.ModuleType(name)
            module.__package__ = "bounded_authority_verifier"
            module.__file__ = str(json_alg.__file__)
            sys.modules[name] = module
            candidate = source.replace(needle, compiled_maximum, 1) if mutated else source
            exec(compile(candidate, f"<{name}:mutated={mutated}>", "exec"), module.__dict__)
            # Execute the identical regression assertion against the real isolated decoder.
            # Neither parser results nor cryptographic primitives are substituted.
            actual_probe = types.FunctionType(
                probe.__code__, {**probe.__globals__, "json_decode": module.json_decode}
            )
            if mutated:
                with pytest.raises(pytest.fail.Exception, match="DID NOT RAISE"):
                    actual_probe(limit, within, outside)
            else:
                actual_probe(limit, within, outside)
    finally:
        sys.modules.pop(name, None)


def test_raw_bounds_construction_mutation_is_killed() -> None:
    from bounded_authority_verifier import bounds as limits
    from bounded_authority_verifier import json_alg
    from test_detached_artifact import test_raw_decoder_refuses_forged_bounds as probe

    source = Path(str(json_alg.__file__)).read_text()
    bounds_source = Path(str(limits.__file__)).read_text()
    # Bounds now validates once and retains an opaque invalid marker. The constructor
    # owns the widening refusal; removing only decoder coercion leaves that refusal intact.
    needle = "if key not in MAXIMA or value <= 0 or value > MAXIMA[key]:"
    assert bounds_source.count(needle) == 1
    name = "bounded_authority_verifier._artifact_numeric_bounds"
    bounds_name = "bounded_authority_verifier._artifact_constructed_bounds"
    try:
        for mutated in (False, True):
            bounded = types.ModuleType(bounds_name)
            bounded.__package__ = "bounded_authority_verifier"
            bounded.__file__ = str(limits.__file__)
            sys.modules[bounds_name] = bounded
            candidate = (
                bounds_source.replace(needle, "if key not in MAXIMA or value <= 0:", 1)
                if mutated
                else bounds_source
            )
            exec(compile(candidate, f"<{bounds_name}:mutated={mutated}>", "exec"), bounded.__dict__)
            module = types.ModuleType(name)
            module.__package__ = "bounded_authority_verifier"
            module.__file__ = str(json_alg.__file__)
            sys.modules[name] = module
            candidate = source.replace(
                "from .bounds import", "from ._artifact_constructed_bounds import"
            )
            exec(compile(candidate, f"<{name}:mutated={mutated}>", "exec"), module.__dict__)
            assert module.json_decode(b"1", bounded.Bounds({"integer_magnitude": 1})).is_ok
            actual_probe = types.FunctionType(
                probe.__code__,
                {**probe.__globals__, "json_decode": module.json_decode, "Bounds": bounded.Bounds},
            )
            arguments = ("integer_magnitude", 9007199254740992, b"9007199254740992")
            if mutated:
                with pytest.raises(pytest.fail.Exception, match="DID NOT RAISE"):
                    actual_probe(*arguments)
            else:
                actual_probe(*arguments)
    finally:
        sys.modules.pop(name, None)
        sys.modules.pop(bounds_name, None)
