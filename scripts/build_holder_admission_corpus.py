#!/usr/bin/env python3
"""Build or check staged holder vectors with independent JWS and request verification.

Issuing keys exist only during generation. The committed corpus holds public keys
and signature segments. Generation keeps the signed bytes of every committed case and
signs only the cases that are missing. The check mode verifies the saved bytes without
any keys beyond those in the corpus.
"""
import argparse
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from build_detached_artifact_corpus import (
    b64, canonical, decode, native_compact, native_decode, native_public, native_signature, typed,
    un64,
)
import detached_artifact_digest_reference as digest_reference
import tool_call_artifact_reference as tool_call

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "priv/conformance/application-profiles/holder-admission"
SOURCES = (
    "scripts/build_holder_admission_corpus.py",
    "scripts/build_detached_artifact_corpus.py",
    "scripts/tool_call_artifact_reference.py",
    "scripts/detached_artifact_digest_reference.py",
    "conformance/generators/mcp-tool-call-schema.json",
)
NOW = 1_800_000_000
INVOCATION = "123e4567-e89b-42d3-a456-426614174001"
AUDIENCES = ["urn:example:audience-a", "urn:example:audience-b"]
FORMAT = "io.bounded-authority/mcp-tool-call"
ARTIFACT = b'{"arguments":{"quantity":3},"name":"update"}'


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def request_digest(major, operation, args):
    # These cases cover integer and whole-valued float tags. JCS renders the
    # numeric node as an integer in both cases, leaving the type tag distinct.
    if type(args.get("quantity")) is float:
        assert args == {"quantity": 3.0}
        projection = ["object", {"quantity": ["float", 3]}]
    else:
        projection = typed(args)
    return b64(sha(f"BAP{major}-REQUEST\0".encode(), canonical([operation, projection])))


def thumbprint(jwk):
    return b64(sha(canonical(jwk)))


def raw_key(jwk):
    return (b"\x04" + un64(jwk["x"]) + un64(jwk["y"])) if jwk["kty"] == "EC" else un64(jwk["x"])


def require(condition):
    if not condition:
        raise ValueError("verification refused")


def admission(row):
    major = row["major"]
    expected = row["holder"]
    grant, proof = ".".join(row["grant"]), ".".join(row["proof"])
    gh, gp = native_decode(grant, major, "grant")
    require(gh["kid"] == expected["kid"] and gp["iss"] == expected["issuer"])
    require(expected["audience"] in gp["aud"])
    now, skew, age = expected["evaluation_time"], expected["clock_skew"], expected["proof_max_age"]
    require(gp["iat"] <= now + skew and gp["nbf"] <= now + skew and gp["exp"] > now - skew)
    keys = row["keys"]
    native_signature(grant, raw_key(keys["issuer_public_key"]), gh["alg"])

    artifact = row["binding"] == "artifact"
    if artifact:
        ph, pp, _, _ = decode(proof, {})
        target = {"ba_art": expected["artifact_digest"], "ba_art_f": expected["artifact_format"]}
    else:
        # The existing independent fixture grammar predates nonce-bearing cases.
        # Validate that grammar on the same parsed claims after removing only nonce.
        from build_detached_artifact_corpus import parse
        ph, pp, _, _ = parse(proof, {})
        without_nonce = {key: value for key, value in pp.items() if key != "nonce"}
        native_decode(".".join([row["proof"][0], b64(canonical(without_nonce)), row["proof"][2]]),
                      major, "proof")
        target = {"htm": expected["method"], "htu": expected["target_uri"]}

    jwk = ph["jwk"]
    require(jwk == keys["holder_public_key"])
    require(gp["cnf"] == {"jkt": thumbprint(jwk)})
    require(pp["ath"] == b64(sha(grant.encode())))
    require(all(pp[key] == value for key, value in target.items()))
    require(now - age - skew <= pp["iat"] <= now + skew)
    require(pp.get("nonce") == expected["nonce"])
    native_signature(proof, raw_key(jwk), ph["alg"])

    facts = dict(
        version=major, issuer=gp["iss"], grant_id=gp["jti"],
        issuer_key_fingerprint=list(un64(thumbprint(keys["issuer_public_key"]))),
        holder_thumbprint=list(un64(thumbprint(jwk))),
        matched_audience=expected["audience"], issued_at=gp["iat"], not_before=gp["nbf"],
        expires_at=gp["exp"], proof_id=pp["jti"], invocation_id=pp["ba_inv"], operation=pp["ba_op"],
        grant_hash=pp["ath"], request_hash=pp["ba_req"], proof_issued_at=pp["iat"],
        authorization="not_evaluated",
    )
    if artifact:
        facts.update(artifact_digest=pp["ba_art"], artifact_format=pp["ba_art_f"])
    else:
        facts["target_uri"] = pp["htu"]

    return gp, pp, list(raw_key(jwk)), facts


def prepared_tool_call(row):
    frame = row["frame"].replace("GRANT_COMPACT", ".".join(row["grant"]))
    frame = frame.replace("PROOF_COMPACT", ".".join(row["proof"]))
    context = dict(artifact_format=FORMAT, operation=row["invocation"]["operation"],
                   required_capabilities=[], transit_metadata_keys=[])
    schema = (ROOT / "conformance/generators/mcp-tool-call-schema.json").read_bytes()
    assert hashlib.sha256(schema).hexdigest() == tool_call.SCHEMA_SHA
    node = digest_reference.NodeJcs()
    try:
        return tool_call.prepare(frame.encode(), context, {}, json.loads(schema)["$defs"],
                                 node, digest_reference)
    finally:
        node.close()


def tagged(value):
    return ["float", value] if type(value) is float else typed(value)


def covered(selector, args):
    """Independent selector algebra: an absent path or another type or number tag never matches."""
    kind = selector["kind"]
    if kind == "all":
        return True
    require(kind in ("equals", "one_of", "lte", "gte"))
    actual = args
    for part in selector["path"]:
        if type(actual) is not dict or part not in actual:
            return False
        actual = actual[part]
    if kind == "equals":
        return tagged(actual) == tagged(selector["value"])
    if kind == "one_of":
        return any(tagged(actual) == tagged(value) for value in selector["values"])
    limit = selector["value"]
    require(type(limit) in (int, float))
    if type(actual) is not type(limit):
        return False
    return actual <= limit if kind == "lte" else actual >= limit


def expected_outcome(row):
    try:
        grant, proof, key, facts = admission(row)
    except (ValueError, InvalidSignature, AssertionError):
        return {"holder": "invalid", "request": "skipped", "classified": "skipped",
                "combined": "invalid"}

    verified = {
        "holder": "valid", "holder_key_bytes": key, "facts": facts,
        "request": "invalid", "classified": "invalid", "combined": "invalid",
    }
    expected = row["invocation"]
    if row.get("frame"):
        prepared = prepared_tool_call(row)
        require(prepared["artifact_base64url"] == b64(ARTIFACT))
        require(prepared["artifact_digest_base64url"] == row["holder"]["artifact_digest"])
        require(prepared["cast_arguments_typed"] == ["object", {"quantity": ["integer", 3]}])
        if row["id"] == "mcp-tool-call":
            require(prepared["request_digest_base64url"] == proof["ba_req"])
    if proof["ba_inv"] != expected["invocation_id"] or proof["ba_op"] != expected["operation"]:
        return verified
    args = expected["cast_arguments"]
    if proof["ba_req"] != request_digest(row["major"], expected["operation"], args):
        return verified
    matches = [op for op in grant["operations"] if op["name"] == expected["operation"]]
    require(len(matches) <= 1)
    if not matches or not all(covered(selector, args) for selector in matches[0]["selectors"]):
        return {**verified, "classified": "outside"}
    return {**verified, "request": "valid", "classified": "valid", "combined": "valid"}


def cases(major, binding):
    artifact = binding == "artifact"
    key = lambda: (ec.generate_private_key(ec.SECP256R1()) if major == 3
                   else Ed25519PrivateKey.generate())
    issuer, holder, other = key(), key(), key()
    _, issuer_jwk = native_public(issuer)
    _, holder_jwk = native_public(holder)
    alg = "ES256" if major == 3 else "EdDSA"
    kid = "key-admission"
    gh = {"alg": alg, "kid": kid, "typ": "ba+cap"}
    gp = {
        "v": major, "iss": "urn:example:issuer", "aud": AUDIENCES, "jti": "grant-admission",
        "iat": NOW - 90, "nbf": NOW - 80, "exp": NOW + 900, "cnf": {"jkt": thumbprint(holder_jwk)},
        "operations": [{"name": "update", "selectors": [{"kind": "equals", "path": ["quantity"], "value": 3}]}],
    }
    grant = native_compact(gh, gp, issuer).split(".")
    wrong_grant_signature = native_compact(gh, {**gp, "jti": "different-grant"}, issuer).split(".")[2]
    artifact_digest = b64(sha(tool_call.DOMAIN, ARTIFACT))
    target = ({"ba_art": artifact_digest, "ba_art_f": FORMAT} if artifact else
              {"htm": "POST", "htu": "https://api.example.test/invoke"})
    pp = {"v": major, "jti": "proof-admission", "iat": NOW, "ba_inv": INVOCATION, "ba_op": "update",
          "ba_req": request_digest(major, "update", {"quantity": 3}), **target}
    ph = {"alg": alg, "typ": "ba+artifact-proof" if artifact else "dpop+jwt", "jwk": holder_jwk}
    expected = {
        "kid": kid, "issuer": gp["iss"], "audience": AUDIENCES[0], "evaluation_time": NOW,
        "clock_skew": 5, "proof_max_age": 30, "nonce": None, "bounds": {},
        **({"artifact_digest": artifact_digest, "artifact_format": FORMAT} if artifact else
           {"method": "POST", "target_uri": "https://api.example.test/invoke"}),
    }
    invocation = {"invocation_id": INVOCATION, "operation": "update", "cast_arguments": {"quantity": 3}}
    rows = []

    def add(label, verdicts, *, signing=holder, claims=None, expected_context=None,
            expected_invocation=None, credential=None, bad_proof_signature=False, frame=None):
        issued = grant if credential is None else credential
        data = {**pp, "ath": b64(sha(".".join(issued).encode())), **(claims or {})}
        _, jwk = native_public(signing)
        header = {**ph, "jwk": jwk}
        proof = native_compact(header, data, signing).split(".")
        if bad_proof_signature:
            proof[2] = native_compact(header, {**data, "jti": "different-proof"}, signing).split(".")[2]
        row = dict(id=label, major=major, binding=binding, grant=issued, proof=proof,
                   keys={"issuer_public_key": issuer_jwk, "holder_public_key": jwk,
                         "issuer_raw": list(raw_key(issuer_jwk))},
                   holder={**expected, **(expected_context or {})},
                   invocation={**invocation, **(expected_invocation or {})})
        if frame is not None:
            row["frame"] = frame
        result = expected_outcome(row)
        assert (result["holder"], result["request"]) == verdicts, (major, binding, label, verdicts)
        row["expected"] = result
        rows.append(row)

    accepted, holder_invalid, request_invalid = (
        ("valid", "valid"), ("invalid", "skipped"), ("valid", "invalid")
    )
    add("audience-a", accepted)
    add("audience-b", accepted, expected_context={"audience": AUDIENCES[1]})
    add("unlisted-audience", holder_invalid, expected_context={"audience": "urn:example:other"})
    add("bad-grant-signature", holder_invalid, credential=[*grant[:2], wrong_grant_signature])
    add("bad-proof-signature", holder_invalid, bad_proof_signature=True)
    add("wrong-holder", holder_invalid, signing=other)
    add("wrong-ath", holder_invalid, claims={"ath": b64(sha(b"other grant"))})
    if artifact:
        add("wrong-artifact-digest", holder_invalid, claims={"ba_art": b64(sha(b"other artifact"))})
        add("wrong-artifact-format", holder_invalid, claims={"ba_art_f": "io.example/other"})
    else:
        add("wrong-method", holder_invalid, claims={"htm": "GET"})
        add("wrong-uri", holder_invalid, claims={"htu": "https://api.example.test/another"})
    add("stale-iat", holder_invalid, claims={"iat": NOW - 36})
    add("future-iat", holder_invalid, claims={"iat": NOW + 6})
    add("absent-nonce", holder_invalid, expected_context={"nonce": "challenge"})
    add("present-nonce", holder_invalid, claims={"nonce": "challenge"})
    add("mismatched-nonce", holder_invalid, claims={"nonce": "other"}, expected_context={"nonce": "challenge"})
    add("challenge", accepted, claims={"nonce": "challenge"}, expected_context={"nonce": "challenge"})
    add("wrong-invocation", request_invalid, claims={"ba_inv": "123e4567-e89b-42d3-a456-426614174002"})
    add("wrong-operation", request_invalid, claims={"ba_op": "other"})
    add("wrong-arguments", request_invalid, expected_invocation={"cast_arguments": {"quantity": 4}})
    add("denied-selector", request_invalid, claims={"ba_req": request_digest(major, "update", {"quantity": 4})},
        expected_invocation={"cast_arguments": {"quantity": 4}})
    if artifact:
        frame = {
            "jsonrpc": "2.0", "id": "rpc-different-from-invocation", "method": "tools/call",
            "params": {"name": "update", "arguments": {"quantity": 3.0},
                       "_meta": {tool_call.CARRIER: {"grant": "GRANT_COMPACT", "proof": "PROOF_COMPACT"},
                                 tool_call.PROTOCOL: tool_call.REVISION, tool_call.CAPABILITIES: {}}},
        }
        # The JSON string preserves the numeric lexeme and is filled with the
        # independently signed compacts by each consumer.
        raw = json.dumps(frame, separators=(",", ":"))
        add("mcp-tool-call", accepted, frame=raw)
        add("mcp-float-cast", request_invalid, frame=raw,
            expected_invocation={"cast_arguments": {"quantity": 3.0}})

    accepted, outside, mismatched = (
        ("valid", "valid"), ("valid", "outside"), ("valid", "invalid")
    )

    def classify(label, outcome, selectors, args, *, operation="update", signed_operation=None,
                 signed_args=None):
        payload = {**gp, "operations": [{"name": "update", "selectors": selectors}]}
        issued = native_compact(gh, payload, issuer).split(".")
        signed = signed_args if signed_args is not None else args
        proof_operation = signed_operation or operation
        digest = request_digest(major, proof_operation, signed)
        request = "valid" if outcome == accepted else "invalid"
        add(label, ("valid", request), credential=issued,
            claims={"ba_op": proof_operation, "ba_req": digest},
            expected_invocation={"operation": operation, "cast_arguments": args})
        assert rows[-1]["expected"]["classified"] == outcome[1], (major, binding, label)

    equals = lambda *path, value: {"kind": "equals", "path": list(path), "value": value}
    three = equals("quantity", value=3)
    member = {"kind": "one_of", "path": ["region"], "values": ["east", "west"]}
    classify("ungranted-operation", outside, [three], {"quantity": 3}, operation="remove")
    classify("one-of-member", accepted, [member], {"region": "west"})
    classify("one-of-mismatch", outside, [member], {"region": "north"})
    classify("missing-argument", outside, [three], {"region": "west"})
    classify("path-through-scalar", outside, [equals("quantity", "unit", value=3)], {"quantity": 3})
    classify("other-json-type", outside, [three], {"quantity": "3"})
    classify("other-number-tag", outside, [three], {"quantity": 3.0})
    classify("second-selector-mismatch", outside, [three, member], {"quantity": 3, "region": "north"})
    classify("wrong-arguments-granted", mismatched, [three], {"quantity": 3},
             signed_args={"quantity": 4})
    classify("wrong-operation-ungranted", mismatched, [three], {"quantity": 3},
             operation="remove", signed_operation="update")
    if major != 1:
        limit = lambda kind, value: {"kind": kind, "path": ["amount"], "value": value}
        for kind, inside, beyond in (("lte", 100, 101), ("gte", 100, 99)):
            classify(kind + "-at-limit", accepted, [limit(kind, 100)], {"amount": inside})
            classify(kind + "-past-limit", outside, [limit(kind, 100)], {"amount": beyond})
        classify("integer-against-float-limit", outside, [limit("lte", 100.5)], {"amount": 100})

    return rows


def index(rows, data):
    pairs = {}
    for row in rows:
        expected = row["expected"]
        key = "/".join([expected["holder"], expected["request"], expected["classified"]])
        pairs[key] = pairs.get(key, 0) + 1
    return {
        "format": "bap-holder-admission/1", "case_count": len(rows), "counts": pairs,
        "private_material_tracked": False,
        "files": [{"path": "cases.json", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}],
        "sources": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        data = (OUT / "cases.json").read_bytes()
        rows = json.loads(data)
        assert json.loads((OUT / "index.json").read_bytes()) == index(rows, data)
        for row in rows:
            header = json.loads(un64(row["proof"][0]))
            assert header["jwk"] == row["keys"]["holder_public_key"], row["id"]
            assert list(raw_key(row["keys"]["issuer_public_key"])) == row["keys"]["issuer_raw"], row["id"]
            assert row["expected"] == expected_outcome(row), row["id"]
    else:
        identity = lambda row: (row["major"], row["binding"], row["id"])
        path = OUT / "cases.json"
        rows = json.loads(path.read_bytes()) if path.exists() else []
        fresh = sum((cases(major, "http") for major in (1, 2, 3)), []) + cases(2, "artifact")
        issued = {identity(row) for row in rows}
        outcomes = {identity(row): row["expected"] for row in fresh}
        for row in rows:
            row["expected"] = expected_outcome(row)
            assert all(row["expected"][key] == outcomes[identity(row)][key]
                       for key in ("holder", "request", "classified", "combined")), row["id"]
        rows += [row for row in fresh if identity(row) not in issued]
        data = canonical(rows) + b"\n"
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "cases.json").write_bytes(data)
        (OUT / "index.json").write_bytes(canonical(index(rows, data)) + b"\n")
    print(f"{len(rows)} holder-admission cases")


if __name__ == "__main__":
    main()
