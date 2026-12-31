"""Session-policy binding with independent bytes and real ephemeral signing keys."""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
from dataclasses import replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bounded_authority_verifier import Ok, bounds_new, json_decode, v2
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.jwk import jwk_from_public_key, thumbprint
from bounded_authority_verifier.v1 import HistoricalPublicKey

INVOCATION = "123e4567-e89b-42d3-a456-426614174000"
OPERATION = "ba.acp.session.create"


@pytest.fixture
def sb() -> Any:
    return importlib.import_module("bounded_authority_verifier.session_bounds")


def ok(result: Any) -> Any:
    assert isinstance(result, Ok), "expected valid result"
    return result.value


def public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def b64(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def policy(sb: Any) -> Any:
    return sb.SandboxBounds(
        ({"path": "/work", "mode": "write"}, {"path": "/opt", "mode": "read"}),
        ({"executable": "/opt/bin/tool", "arguments": ["--serve", {"rest": True}]},),
        ("https://api.example.test/mcp", "https://api.example.test/events"),
        {"broker": "https://broker.example.test/publish"},
    )


def session(sb: Any) -> Any:
    return sb.SessionContext(
        "/work/project",
        ({"path": "/work/project", "mode": "write"}, {"path": "/opt", "mode": "read"}),
        (
            {"type": "http", "name": "api", "url": "https://api.example.test/mcp", "headers": []},
            {"name": "helper", "command": "/opt/bin/tool", "args": ["--serve", "extra"], "env": []},
        ),
    )


def sign(sb: Any, name: str, value: Any, key: Ed25519PrivateKey) -> bytes:
    si = ok(getattr(sb, name + "_signing_input")(value))
    signature = key.sign(si.protected_segment + b"." + si.payload_segment)
    return ok(getattr(sb, "assemble_" + name)(si, signature))


def rewrite(token: bytes, key: Ed25519PrivateKey, payload: Any = None, header: Any = None) -> bytes:
    h, p, _ = token.split(b".")
    hd = json.loads(base64.urlsafe_b64decode(h + b"=" * (-len(h) % 4)))
    pd = json.loads(base64.urlsafe_b64decode(p + b"=" * (-len(p) % 4)))
    if header is not None:
        hd = header(hd)
    if payload is not None:
        pd = payload(pd)
    message = b64(canonical(hd)) + b"." + b64(canonical(pd))
    return message + b"." + b64(key.sign(message))


def fixture(sb: Any) -> dict[str, Any]:
    issuer, holder, host = (Ed25519PrivateKey.generate() for _ in range(3))
    p, sc = policy(sb), session(sb)
    statement = sb.BoundsStatement(
        "issuer",
        "urn:issuer",
        "urn:host",
        "blueprint:opaque",
        "challenge",
        990,
        980,
        1200,
        "urn:decision",
        p,
    )
    compact = sign(sb, "bounds_statement", statement, issuer)
    sx = sb.ExpectedBoundsStatement(
        HistoricalPublicKey("issuer", public(issuer), 0, None),
        "urn:issuer",
        "urn:host",
        "blueprint:opaque",
        "challenge",
        "urn:decision",
        1000,
        0,
        (),
    )
    intent = sb.SessionIntent(
        sc.working_directory,
        sc.roots,
        sc.tool_servers,
        ok(sb.bounds_digest(p)),
        hashlib.sha256(compact).digest(),
    )
    grant = v2.GrantProducer(
        "issuer",
        "urn:issuer",
        "grant",
        ("urn:host",),
        0,
        0,
        2000,
        _unwrap(thumbprint(_unwrap(jwk_from_public_key(public(holder))))),
        (v2.OperationInput(OPERATION, ("all",)),),
    )
    gi = ok(v2.grant_signing_input(grant))
    grant_compact = ok(
        v2.assemble_compact(gi, issuer.sign(gi.protected_segment + b"." + gi.payload_segment))
    )
    proof = sb.SessionProof(
        public(holder),
        grant_compact,
        "proof",
        INVOCATION,
        1000,
        "challenge",
        "https://agent.example.test/acp",
        intent,
    )
    pi = ok(sb.session_proof_signing_input(proof))
    proof_compact = ok(
        v2.assemble_compact(pi, holder.sign(pi.protected_segment + b"." + pi.payload_segment))
    )
    px = sb.ExpectedSession(
        v2.TrustedIssuer("issuer", public(issuer)),
        "urn:issuer",
        "urn:host",
        proof.target_uri,
        INVOCATION,
        300,
        intent,
        compact,
        sx,
    )
    mechanisms = []
    for name, rows, mechanism in (
        ("file_system_roots", p.file_system_roots, "filesystem-mediation"),
        ("command_patterns", p.command_patterns, "process-mediation"),
        ("network_destinations", p.network_destinations, "network-mediation"),
    ):
        mechanisms.append({"member": "/" + name, "mechanism": mechanism})
        mechanisms.extend(
            {"member": f"/{name}/{i}", "mechanism": mechanism} for i in range(len(rows))
        )
    mechanisms.extend(
        (
            {"member": "/publication", "mechanism": "publication-broker"},
            {"member": "/publication/broker", "mechanism": "publication-broker"},
        )
    )
    ack = sb.EnforcementAcknowledgment(
        "host",
        intent.bounds_digest,
        intent.statement_digest,
        INVOCATION,
        "session:created",
        995,
        tuple(sorted(mechanisms, key=lambda row: row["member"])),
    )
    ack_compact = sign(sb, "enforcement_acknowledgment", ack, host)
    ax = sb.ExpectedAcknowledgment(
        HistoricalPublicKey("host", public(host), 0, None),
        INVOCATION,
        "session:created",
        compact,
        sx,
        sc,
    )
    return {
        "policy": p,
        "context": sc,
        "statement": statement,
        "statement_compact": compact,
        "statement_expected": sx,
        "intent": intent,
        "proof": proof,
        "grant_compact": grant_compact,
        "proof_compact": proof_compact,
        "session_expected": px,
        "ack": ack,
        "ack_compact": ack_compact,
        "ack_expected": ax,
        "issuer": issuer,
        "holder": holder,
        "host": host,
    }


def test_independent_canonical_policy_and_domain_framing(sb: Any) -> None:
    p = policy(sb)
    expected = canonical(
        {
            "file_system_roots": sorted(p.file_system_roots, key=lambda r: r["path"]),
            "command_patterns": list(p.command_patterns),
            "network_destinations": sorted(p.network_destinations),
            "publication": p.publication,
        }
    )
    assert ok(sb.canonical_bounds(p)) == expected
    assert (
        ok(sb.bounds_digest(p))
        == hashlib.sha256(
            b"BAP-SESSION-BOUNDS\x00BOUNDS\x00" + len(expected).to_bytes(8, "big") + expected
        ).digest()
    )
    assert (
        ok(
            sb.canonical_bounds(
                replace(
                    p,
                    file_system_roots=p.file_system_roots[::-1],
                    network_destinations=p.network_destinations[::-1],
                )
            )
        )
        == expected
    )
    ok(sb.canonical_bounds(p, _unwrap(bounds_new({"jcs_bytes": len(expected)}))))
    assert not sb.canonical_bounds(p, _unwrap(bounds_new({"jcs_bytes": len(expected) - 1}))).is_ok
    assert not sb.canonical_bounds(p, _unwrap(bounds_new({"array_items": 5}))).is_ok


@pytest.mark.parametrize(
    "path",
    [
        "",
        "relative",
        "/work/",
        "/work//x",
        "/work/.",
        "/work/../x",
        "/work\\x",
        "/work\x00x",
        "/work\nx",
        "/work\x7fx",
        "C:/work",
    ],
)
def test_path_refusal_has_a_containment_positive_control(sb: Any, path: str) -> None:
    p, sc = policy(sb), session(sb)
    assert sb.within_bounds(p, sc)
    assert not sb.within_bounds(p, replace(sc, working_directory=path))
    assert not sb.canonical_bounds(
        replace(p, file_system_roots=({"path": path, "mode": "read"},))
    ).is_ok


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://api.example.test/mcp",
        "https://API.example.test/mcp",
        "https://api.example.test:443/mcp",
        "https://api.example.test:0444/mcp",
        "https://api.example.test/mcp?q=1",
        "https://api.example.test/mcp#x",
        "https://u@api.example.test/mcp",
        "https://*.example.test/mcp",
        "https://[v1.ab]/mcp",
        "https://[fe80::1%25eth0]/mcp",
    ],
)
def test_destination_fixed_point_and_extra_refusals(sb: Any, endpoint: str) -> None:
    p = policy(sb)
    ok(sb.canonical_bounds(p))
    assert not sb.canonical_bounds(replace(p, network_destinations=(endpoint,))).is_ok
    assert not sb.canonical_bounds(replace(p, publication={"broker": endpoint})).is_ok


def test_destination_acceptance_keeps_inherited_reg_name_fixed_points(sb: Any) -> None:
    p = policy(sb)
    for endpoint in (
        "https://api.example.test./mcp",
        "https://a!b.example.test/mcp",
        "https://127.0.0.1/mcp",
        "https://[::1]/mcp",
        "https://api.example.test:444/mcp",
    ):
        ok(sb.canonical_bounds(replace(p, network_destinations=(endpoint,))))


def test_containment_root_modes_server_fields_and_command_matching(sb: Any) -> None:
    p, sc = policy(sb), session(sb)
    assert sb.within_bounds(p, sc)
    for changed in (
        replace(sc, working_directory="/workspace"),
        replace(sc, roots=()),
        replace(sc, roots=({"path": "/opt", "mode": "write"},)),
        replace(
            sc,
            tool_servers=(
                {
                    "type": "http",
                    "name": "api",
                    "url": "https://api.example.test/mcp/child",
                    "headers": [],
                },
            ),
        ),
        replace(
            sc,
            tool_servers=(
                {"name": "helper", "command": "/opt/bin/tool", "args": ["other"], "env": []},
            ),
        ),
    ):
        assert not sb.within_bounds(p, changed)
    for args in (["--serve"], ["--serve", ""], ["--serve", "a", "b"]):
        assert sb.within_bounds(
            p,
            replace(
                sc,
                tool_servers=(
                    {"name": "helper", "command": "/opt/bin/tool", "args": args, "env": []},
                ),
            ),
        )
    for command in (
        {"executable": "/opt/bin/tool", "arguments": [{"rest": True}, "late"]},
        {"executable": "/opt/bin/tool", "arguments": [{"rest": False}]},
        {"executable": "/opt/bin/tool", "arguments": ["a\x00b"]},
    ):
        assert not sb.canonical_bounds(replace(p, command_patterns=(command,))).is_ok
    assert sb.within_bounds(p, replace(sc, tool_servers=()))
    assert not sb.within_bounds(p, replace(sc, tool_servers=sc.tool_servers + sc.tool_servers[:1]))


def test_real_statements_seen_nonce_controls_and_redacted_facts(sb: Any) -> None:
    c = fixture(sb)
    facts = ok(sb.check_bounds_statement(c["statement_compact"], c["statement_expected"]))
    decoded = ok(sb.decode_bounds_statement(c["statement_compact"]))
    assert facts.version == 1 and facts.trust == "not_evaluated"
    assert facts.verification == "signature_and_binding" and decoded.verification == "not_evaluated"
    assert (
        facts.bounds_digest == c["intent"].bounds_digest
        and facts.statement_digest == c["intent"].statement_digest
    )
    assert facts.nonce == decoded.nonce == "challenge"
    for value in (facts, decoded, c["statement"], c["statement_expected"], c["intent"]):
        assert "redacted" in repr(value)
    seen = replace(c["statement_expected"], seen_nonces=("other",))
    ok(sb.check_bounds_statement(c["statement_compact"], seen))
    assert not sb.check_bounds_statement(
        c["statement_compact"], replace(seen, seen_nonces=("other", "challenge"))
    ).is_ok
    assert not sb.check_bounds_statement(
        c["statement_compact"], replace(seen, seen_nonces=("other", "other"))
    ).is_ok
    for field in ("issuer", "audience", "build_identity", "nonce", "decision_id"):
        assert not sb.check_bounds_statement(
            c["statement_compact"], replace(c["statement_expected"], **{field: "other"})
        ).is_ok


def test_statement_time_edges_and_historical_key_windows(sb: Any) -> None:
    c = fixture(sb)
    for field, good, bad in (("iat", 1000, 1001), ("nbf", 1000, 1001), ("exp", 1001, 1000)):
        for value, accepted in ((good, True), (bad, False)):
            token = rewrite(
                c["statement_compact"],
                c["issuer"],
                lambda p, field=field, value=value: {**p, field: value},
            )
            assert sb.check_bounds_statement(token, c["statement_expected"]).is_ok == accepted
    for field, good, bad in (("valid_from", 990, 991), ("valid_before", 991, 990)):
        for value, accepted in ((good, True), (bad, False)):
            key = replace(c["statement_expected"].trusted_issuer, **{field: value})
            assert (
                sb.check_bounds_statement(
                    c["statement_compact"], replace(c["statement_expected"], trusted_issuer=key)
                ).is_ok
                == accepted
            )


def test_session_wrapper_and_generic_major_two_agree_only_with_complete_context(sb: Any) -> None:
    c = fixture(sb)
    args = ok(sb.session_arguments(c["intent"]))
    ordinary = v2.ExpectedRequest(
        c["session_expected"].trusted_issuer,
        "urn:issuer",
        "urn:host",
        "POST",
        c["proof"].target_uri,
        INVOCATION,
        OPERATION,
        args,
        1000,
        0,
        300,
        v2.NonceRequired("challenge"),
    )
    ok(v2.check_envelope(c["grant_compact"], c["proof_compact"], ordinary))
    facts = ok(
        sb.check_session_proof(c["grant_compact"], c["proof_compact"], c["session_expected"])
    )
    assert facts.authorization == "not_evaluated"
    for field in ("bounds_digest", "statement_digest"):
        for digest in (bytes(32), b"x", bytes(33)):
            changed = replace(c["intent"], **{field: digest})
            assert not sb.session_arguments(changed).is_ok
            assert not sb.session_proof_signing_input(replace(c["proof"], intent=changed)).is_ok
        source = {
            "working_directory": c["intent"].working_directory,
            "roots": sorted(c["intent"].roots, key=lambda r: r["path"]),
            "tool_servers": sorted(c["intent"].tool_servers, key=lambda r: r["name"]),
            "bounds_digest": b64(c["intent"].bounds_digest).decode(),
            "statement_digest": b64(c["intent"].statement_digest).decode(),
        }
        del source[field]
        incomplete = _unwrap(json_decode(canonical(source)))
        proof = v2.ProofProducer(
            public(c["holder"]),
            "proof",
            "POST",
            c["proof"].target_uri,
            1000,
            INVOCATION,
            OPERATION,
            c["grant_compact"],
            incomplete,
            "challenge",
        )
        pi = ok(v2.proof_signing_input(proof))
        compact = ok(
            v2.assemble_compact(
                pi, c["holder"].sign(pi.protected_segment + b"." + pi.payload_segment)
            )
        )
        ok(
            v2.check_envelope(
                c["grant_compact"], compact, replace(ordinary, cast_arguments=incomplete)
            )
        )
        assert not sb.check_session_proof(c["grant_compact"], compact, c["session_expected"]).is_ok


def test_acknowledgment_exact_coverage_bindings_and_historical_window(sb: Any) -> None:
    c = fixture(sb)
    facts = ok(sb.check_enforcement_acknowledgment(c["ack_compact"], c["ack_expected"]))
    assert facts.trust == "not_evaluated" and facts.verification == "signature_and_binding"
    assert "redacted" in repr(facts)
    for i in range(len(c["ack"].mechanisms)):
        entries = list(c["ack"].mechanisms)
        del entries[i]
        compact = rewrite(
            c["ack_compact"], c["host"], lambda p, entries=entries: {**p, "mechanisms": entries}
        )
        assert not sb.check_enforcement_acknowledgment(compact, c["ack_expected"]).is_ok
    for name, value in (
        ("bounds_digest", b64(b"x" * 32).decode()),
        ("statement_digest", b64(b"y" * 32).decode()),
        ("ba_inv", "123e4567-e89b-42d3-a456-426614174001"),
        ("session_id", "other"),
    ):
        compact = rewrite(
            c["ack_compact"], c["host"], lambda p, name=name, value=value: {**p, name: value}
        )
        assert not sb.check_enforcement_acknowledgment(compact, c["ack_expected"]).is_ok
    for field, good, bad in (("valid_from", 995, 996), ("valid_before", 996, 995)):
        for value, accepted in ((good, True), (bad, False)):
            key = replace(c["ack_expected"].trusted_host, **{field: value})
            assert (
                sb.check_enforcement_acknowledgment(
                    c["ack_compact"], replace(c["ack_expected"], trusted_host=key)
                ).is_ok
                == accepted
            )
    compact = sign(sb, "enforcement_acknowledgment", replace(c["ack"], issued_at=5000), c["host"])
    ok(sb.check_enforcement_acknowledgment(compact, c["ack_expected"]))


def test_signed_wire_closure_wrong_type_and_key_substitution(sb: Any) -> None:
    c = fixture(sb)
    for name, compact, key, expected in (
        ("bounds_statement", c["statement_compact"], c["issuer"], c["statement_expected"]),
        ("enforcement_acknowledgment", c["ack_compact"], c["host"], c["ack_expected"]),
    ):
        decode = getattr(sb, "decode_" + name)
        check = getattr(sb, "check_" + name)
        ok(decode(compact))
        for header in (
            lambda h: {**h, "alg": "ES256"},
            lambda h: {**h, "typ": h["typ"] + "-es256"},
            lambda h: {**h, "extra": True},
        ):
            token = rewrite(compact, key, header=header)
            assert not decode(token).is_ok and not check(token, expected).is_ok
        for payload in (
            lambda p: {**p, "extra": True},
            lambda p: {**p, "v": 2},
            lambda p: {k: v for k, v in p.items() if k != "iat"},
        ):
            assert not decode(rewrite(compact, key, payload=payload)).is_ok
        wrong_key = Ed25519PrivateKey.generate()
        assert not check(rewrite(compact, wrong_key), expected).is_ok
        assert not check(compact, {"expected": expected}).is_ok


def test_independent_indexed_corpus_executes_every_case(sb: Any) -> None:
    from session_bounds_corpus import run_corpus

    result = run_corpus(sb)
    assert result["total"] > 0 and result["failed"] == 0 and result["skipped"] == 0
