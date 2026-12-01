#!/usr/bin/env python3
"""Sign and check the authenticated ES256 successor cases independently."""

import argparse
import json

from cryptography.hazmat.primitives.asymmetric import ec

from build_approval_corpora import (
    CORPORA,
    DIGESTS,
    HEADERS,
    INTEGERS,
    ORDER,
    STRINGS,
    b64,
    CA_MAX,
    claims,
    demand,
    fixture_keys,
    frame,
    freeze,
    public_bytes,
    replace_sig,
    sha,
    signed,
    suite_matches,
    unb64,
    valid_signature,
)

PROFILE = "bap-authenticated-operations/1"
ROOT = CORPORA / "authenticated-operations"
EDDSA = "attestation-profiles/content-assertion/v1"
ES256 = "attestation-profiles/content-assertion-es256/v1"
CONTEXT = {
    "issuer": "iss",
    "audience": "aud",
    "subject": "sub",
    "profile": "profile",
    "profile_digest": "profile_digest",
    "content_digest": "content_digest",
}


def payload(facts):
    return {field: facts[field] for field in STRINGS + DIGESTS + INTEGERS} | {"v": 1}


def side(compact, assertion, key, kid):
    return {
        "compact": compact,
        "context": {field: assertion[claim] for field, claim in CONTEXT.items()}
        | {
            "attestor": {
                "key_id": kid,
                "public_key": b64(public_bytes(key.public_key(), "es256")),
                "valid_from": assertion["iat"],
                "valid_before": assertion["exp"],
            },
            "now": assertion["nbf"],
        },
    }


def verified(side):
    compact, context = side["compact"], side["context"]
    try:
        limits = CA_MAX
        header, data, message, signature = frame(compact, limits)
        assertion = claims(data, limits)
        attestor = context["attestor"]
        demand(suite_matches(header, "es256") and header["kid"] == attestor["key_id"])
        demand(all(assertion[claim] == context[field] for field, claim in CONTEXT.items()))
        demand(attestor["valid_from"] <= assertion["iat"] <= assertion["nbf"])
        demand(assertion["exp"] <= attestor["valid_before"])
        demand(assertion["nbf"] <= context["now"] < assertion["exp"])
        demand(valid_signature(message, signature, unb64(attestor["public_key"]), "es256"))
        return assertion
    except ValueError:
        return None


def pair(case_id, previous, next_, expected, valid_sides=(True, True)):
    p, n = verified(previous), verified(next_)
    demand((p is not None, n is not None) == valid_sides)
    matches = (
        p is not None
        and n is not None
        and all(p[k] == n[k] for k in ("iss", "aud", "sub", "profile", "profile_digest"))
        and n["gen"] == p["gen"] + 1
        and n["prev"] == b64(sha(previous["compact"].encode()))
        and n["iat"] >= p["iat"]
        and n["jti"] != p["jti"]
    )
    demand(matches == (expected == "ok"))
    return {
        "id": case_id,
        "predecessor": previous,
        "successor": next_,
        "expected": {
            "predecessor": "valid" if p else "invalid",
            "successor": "valid" if n else "invalid",
            "relation": expected,
        },
    }


def alter_signature(compact):
    sig = unb64(compact.rsplit(".", 1)[1])
    s = int.from_bytes(sig[32:], "big")
    changed = (s % (ORDER // 2) + 1).to_bytes(32, "big")
    return replace_sig(compact, sig[:32] + changed)


def build():
    keys = fixture_keys()
    primary = keys["es256"]
    material = sha(b"BAP authenticated operations rotation fixture")
    rotated = ec.derive_private_key(int.from_bytes(material, "big") % (ORDER - 1) + 1,
                                    ec.SECP256R1())
    old_kid, new_kid = "lineage-first", "lineage-rotated"
    es_legacy = json.loads((CORPORA / ES256 / "successor-cases.json").read_bytes())
    ed_legacy = json.loads((CORPORA / EDDSA / "successor-cases.json").read_bytes())
    cases, mapping = [], {EDDSA: {}, ES256: {}}

    def issue(assertion, key, kid, suite="es256"):
        signer = keys["eddsa"] if suite == "eddsa" else key
        return signed(signer, suite, HEADERS[suite] | {"kid": kid}, assertion)

    for item in es_legacy:
        previous = payload(item["predecessor"])
        successor = payload(item["successor"])
        previous_suite, next_suite = item["previous_suite"], item["next_suite"]
        first = issue(previous, primary, old_kid, previous_suite)
        if successor["prev"] == item["predecessor"]["digest"]:
            successor["prev"] = b64(sha(first.encode()))
        second = issue(successor, rotated, new_kid, next_suite)
        previous_side = side(first, previous, primary, old_kid)
        next_side = side(second, successor, rotated, new_kid)
        case_id = "signed-" + item["id"]
        cases.append(pair(case_id, previous_side, next_side, item["expected"],
                          (previous_suite == "es256", next_suite == "es256")))
        mapping[ES256][item["id"]] = case_id

    baseline = next(case for case in cases if case["id"] == "signed-pair-successor")
    first = baseline["predecessor"]
    next_ = baseline["successor"]
    first_claims, next_claims = verified(first), verified(next_)
    demand(first_claims is not None and next_claims is not None)
    later = next_claims | {
        "iat": first_claims["exp"],
        "nbf": first_claims["exp"],
        "exp": first_claims["exp"] + 300,
    }
    historical = side(issue(later, rotated, new_kid), later, rotated, new_kid)
    demand(historical["context"]["now"] >= first_claims["exp"])
    cases.append(pair("historical-predecessor-rotated-key", first, historical, "ok"))

    bad_first = alter_signature(first["compact"])
    linked = next_claims | {"prev": b64(sha(bad_first.encode()))}
    linked_side = side(issue(linked, rotated, new_kid), linked, rotated, new_kid)
    cases.append(pair("invalid-predecessor-signature", first | {"compact": bad_first},
                      linked_side, "invalid", (False, True)))
    bad_next = next_ | {"compact": alter_signature(next_["compact"])}
    cases.append(pair("invalid-successor-signature", first, bad_next, "invalid", (True, False)))

    for item in ed_legacy:
        if any("facts_overrides" in item[name] for name in ("predecessor", "successor")):
            mapping[EDDSA][item["id"]] = "unrepresentable"
    demand(len(mapping[ES256]) == 12 and len(mapping[EDDSA]) == 3)
    return {
        "profile.json": {"profile": PROFILE, "revision": 1},
        "legacy-map.json": mapping,
        "signed-successor-cases.json": cases,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    options = parser.parse_args()
    freeze(ROOT, PROFILE, build(), options.verify)
