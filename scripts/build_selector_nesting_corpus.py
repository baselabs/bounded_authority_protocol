#!/usr/bin/env python3
"""Write or verify the signed selector-nesting corpus using published fixture keys."""

import argparse
import json

from build_approval_corpora import CORPORA, b64, canonical, fixture_keys, public_bytes, sha, signed

PROFILE = "bap-selector-nesting/1"
FORMAT = "bounded-authority-protocol-selector-nesting-conformance"
ROOT = CORPORA / "selector-nesting"
MAJORS = (1, 2, 3)
REVISION = 1
JSON_DEPTH = 32
ISSUER = "https://issuer.example.test"
AUDIENCE = "https://resource.example.test"
TARGET = f"{AUDIENCE}/invoke"
INVOCATION = "550e8400-e29b-41d4-a716-446655440000"
OPERATION = "transfer"
KEY_ID = "issuer"
RULE = "REQ1-SELECTOR-semantic-identity"

# Count containers, including the payload root. An equals value sits inside five:
# payload object, operations array, operation object, selectors array, selector object.
# A one_of candidate also sits inside the values array. The respective grant maxima
# are 32 - 5 = 27 and 32 - 6 = 26 containers.
EQUALS_WIRE_DEPTH = JSON_DEPTH - 5
ONE_OF_WIRE_DEPTH = JSON_DEPTH - 6

# A matching value must also fit in JCS([operation, typed(arguments)]). With a
# one-member arguments object, the outer array takes one level, the tagged object
# takes two, each value container takes two, and the leaf tag takes one. Thus
# 1 + 2 + 2 * value_depth + 1 <= 32, or at most 14 containers in a match.
MATCH_DEPTH = (JSON_DEPTH - 4) // 2


def depth(value):
    if isinstance(value, dict):
        return 1 + max(map(depth, value.values()), default=0)
    if isinstance(value, list):
        return 1 + max(map(depth, value), default=0)
    return 0


def nested(levels, leaf):
    for level in range(levels):
        leaf = [leaf] if level % 2 == 0 else {"child": leaf}
    return leaf


def typed(value):
    # This corpus uses only ASCII keys, objects, arrays and small integral numbers.
    # RFC 8785 writes the float 1.0 as 1; the enclosing tag preserves its type.
    if isinstance(value, dict):
        return ["object", {key: typed(member) for key, member in value.items()}]
    if isinstance(value, list):
        return ["array", [typed(item) for item in value]]
    if isinstance(value, float):
        return ["float", int(value)]
    return ["integer", value]


def selector_cases():
    wire_candidate = nested(ONE_OF_WIRE_DEPTH, 1)
    wire_value = nested(EQUALS_WIRE_DEPTH, 1)
    match = nested(MATCH_DEPTH, 1)
    integer = {"nested": {"number": 1}}
    floating = {"nested": {"number": 1.0}}
    ordered_object = {"a": {"value": 1}, "b": [2]}
    reordered_object = {"b": [2], "a": {"value": 1}}

    return [
        ("one-of-deep-before-match", "one_of", [wire_candidate, 2], 2, True,
         "A maximum-depth grant candidate precedes the matching scalar."),
        ("one-of-deep-match", "one_of", [2, match], match, True,
         "The matching candidate has the maximum depth a request can bind."),
        ("one-of-deep-no-match", "one_of", [wire_candidate, 2], 3, False,
         "A maximum-depth grant candidate and a scalar both differ from the request."),
        ("one-of-nested-int-vs-float", "one_of", [integer], floating, False,
         "A nested integer differs from an equal-magnitude request float."),
        ("one-of-nested-float-vs-int", "one_of", [floating], integer, False,
         "A nested float differs from an equal-magnitude request integer."),
        ("one-of-nested-object-reordered", "one_of", [ordered_object], reordered_object, True,
         "The request object has the same members in reverse order."),
        ("one-of-nested-array-reordered", "one_of", [{"items": [[1], [2]]}],
         {"items": [[2], [1]]}, False, "The request array has its items in reverse order."),
        ("equals-deep-match", "equals", match, match, True,
         "The matching value has the maximum depth a request can bind."),
        ("equals-deep-no-match", "equals", wire_value, 2, False,
         "A maximum-depth grant value differs from the scalar request."),
    ]


def envelope_cases(major, key):
    suite, alg = ("es256", "ES256") if major == 3 else ("eddsa", "EdDSA")
    raw_public = public_bytes(key.public_key(), suite)
    if major == 3:
        jwk = {"kty": "EC", "crv": "P-256", "x": b64(raw_public[1:33]), "y": b64(raw_public[33:])}
    else:
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(raw_public)}
    # Reuse the published key for each of the two signing roles in these fixtures.
    thumbprint = b64(sha(canonical(jwk)))
    for name, kind, value, target, matches, construction in selector_cases():
        case_id = f"envelope-v{major}-{name}"
        selector = {"kind": kind, "path": ["x"], "values" if kind == "one_of" else "value": value}
        payload = {
            "v": major, "iss": ISSUER, "jti": f"urn:example:grant:{case_id}",
            "aud": [AUDIENCE], "iat": 1000, "nbf": 1000, "exp": 2000,
            "cnf": {"jkt": thumbprint}, "operations": [{"name": OPERATION, "selectors": [selector]}],
        }
        arguments = {"x": target}
        projected = [OPERATION, typed(arguments)]
        assert depth(payload) <= JSON_DEPTH and depth(projected) <= JSON_DEPTH, case_id
        if name in {"one-of-deep-before-match", "one-of-deep-no-match", "equals-deep-no-match"}:
            assert depth(payload) == JSON_DEPTH, case_id
        if name in {"one-of-deep-match", "equals-deep-match"}:
            assert depth(projected) == JSON_DEPTH, case_id

        # JSON serialization of the grant preserves the integral float lexeme in
        # the two cross-tag cases. The signature covers those exact payload bytes.
        grant = signed(key, suite, {"alg": alg, "kid": KEY_ID, "typ": "ba+cap"}, payload)
        request_digest = b64(sha(f"BAP{major}-REQUEST\0".encode() + canonical(projected)))
        proof = signed(key, suite, {"alg": alg, "jwk": jwk, "typ": "dpop+jwt"}, {
            "v": major, "jti": f"urn:example:proof:{case_id}", "iat": 1100, "htm": "POST",
            "htu": TARGET, "ath": b64(sha(grant.encode())), "ba_inv": INVOCATION,
            "ba_op": OPERATION, "ba_req": request_digest,
        })
        yield {
            "id": case_id, "rule": RULE, "major": major, "surface": "check_envelope",
            "class": "valid" if matches else "invalid_selector", "construction": construction,
            "input": {"grant": grant, "proof": proof, "expected": {
                "audience": AUDIENCE, "cast_arguments_json": json.dumps(arguments, separators=(",", ":")),
                "clock_skew": 60, "evaluation_time": 1200, "invocation_id": INVOCATION,
                "issuer": ISSUER, "method": "POST", "operation": OPERATION, "proof_max_age": 300,
                "target_uri": TARGET, "trusted_issuer": {"key_id": KEY_ID, "public_key": b64(raw_public)},
            }},
            "expected": {"verdict": "valid" if matches else "invalid"},
        }


def corpus_files():
    keys = fixture_keys()
    documents = {}
    for major in MAJORS:
        suite = "es256" if major == 3 else "eddsa"
        documents[f"cases/envelope/major-{major}.json"] = {
            "format": f"{FORMAT}-cases", "family": "envelope",
            "provenance": {"private_material_tracked": False},
            "cases": list(envelope_cases(major, keys[suite])),
        }
    documents["profile.json"] = {
        "format": f"{FORMAT}-profile", "profile": PROFILE, "revision": REVISION,
        "families": ["envelope"], "requirement_ids": [RULE],
        "case_envelope": {
            "common": "id, rule, major, surface, class, construction, input, expected",
            "typed_text": "cast_arguments_json preserves the integer and float lexemes",
        },
        "rule": "Nested selector equality preserves scalar types and array order. Object member order is irrelevant.",
        "verdict_source": "The selector rule and each case's construction.",
    }
    documents["revision.json"] = {
        "format": f"{FORMAT}-corpus-revision", "revision": REVISION,
        "generated_from": "scripts/build_selector_nesting_corpus.py",
    }
    files = {path: canonical(doc) for path, doc in documents.items()}
    entries = [
        {"path": path, "sha256": sha(raw).hex(), "cases": len(documents[path].get("cases", []))}
        for path, raw in sorted(files.items())
    ]
    total = sum(entry["cases"] for entry in entries)
    files["index.json"] = canonical({
        "format": f"{FORMAT}-corpus-index", "profile": PROFILE, "revision": REVISION,
        "private_material_tracked": False, "total_cases": total, "files": entries,
        "families": {"envelope": total},
    })
    return total, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    total, files = corpus_files()
    for path, raw in files.items():
        target = ROOT / path
        if args.write:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        elif target.read_bytes() != raw:
            raise SystemExit(f"fixture drift: {path}")
    actual = {path.relative_to(ROOT).as_posix() for path in ROOT.rglob("*") if path.is_file()}
    if actual != files.keys():
        raise SystemExit("selector-nesting corpus file set differs from generated files")
    print(f"{PROFILE}: {total} cases, index SHA-256 {sha(files['index.json']).hex()}")


if __name__ == "__main__":
    main()
