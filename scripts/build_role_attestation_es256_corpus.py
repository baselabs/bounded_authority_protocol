#!/usr/bin/env python3
"""Build and check the standalone P-256 role-attestation vectors from the wire specification."""

import argparse
from collections import Counter
import json

from cryptography.hazmat.primitives.asymmetric import ec, utils

import build_approval_corpora as reference

ROOT = reference.CORPORA / "attestation-profiles/role-attestation-es256/v1"
PROFILE = "bap-role-attestation-es256/1"
TYPE = "ba+role-attestation-es256"
KIND = "role_attestation_es256"
CASES = "attestation-cases.json"
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = reference.ORDER
M = reference.MAGNITUDE
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

b64, unb64 = reference.b64, reference.unb64
canonical, sha, demand = reference.canonical, reference.sha, reference.demand


def read(path):
    return json.loads((reference.CORPORA / path).read_bytes())


def saved_case(path, predicate):
    cases = read(path)
    return next(case for case in (cases["cases"] if isinstance(cases, dict) else cases)
                if predicate(case))


def bounded_key(encoded):
    raw = unb64(encoded)
    demand(len(raw) == 65 and raw[0] == 4)
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    return raw


def parse(compact, bounds):
    header, raw_payload, message, signature = reference.frame(compact, bounds)
    demand(header["alg"] == "ES256" and header["typ"] == TYPE)
    payload = reference.bounded_object(raw_payload, bounds)
    demand(payload.keys() == {"v", "jti", "key_id", "public_key", "role", "nbf", "exp"})
    demand(type(payload["v"]) is int and payload["v"] == 1)
    demand(reference.identifier(payload["jti"], bounds["identifier_bytes"]))
    demand(reference.kid_ok(payload["key_id"], bounds))
    public_key = bounded_key(payload["public_key"])
    demand(len(payload["public_key"]) <= bounds["encoded_segment_bytes"]
           and len(public_key) <= bounds["decoded_segment_bytes"])
    demand(payload["role"] in ("issuer", "holder"))
    demand(all(reference.integer(payload[name], bounds["integer_magnitude"]) for name in ("nbf", "exp")))
    demand(payload["nbf"] < payload["exp"])
    return header, payload, message, signature


def checked_facts(header, payload, message, signature, profile, overrides, bounds):
    attestor = profile["attestor"] | {
        name: overrides["attestor_" + name] for name in profile["attestor"]
        if "attestor_" + name in overrides
    }
    subject_id = overrides.get("subject_key_id", profile["subject"]["key_id"])
    attestor["public_key"] = overrides.get("attestor_sec1", attestor["public_key"])
    subject_public = overrides.get("subject_sec1", profile["subject"]["public_key"])
    now = overrides.get("now", profile["now"])
    cap = bounds["integer_magnitude"]
    demand(reference.kid_ok(attestor["key_id"], bounds) and reference.kid_ok(subject_id, bounds))
    attestor_raw = bounded_key(attestor["public_key"])
    subject_raw = bounded_key(subject_public)
    demand(reference.integer(now, cap))
    demand(reference.integer(attestor["valid_from"], cap))
    end = attestor["valid_before"]
    demand(end == "unbounded" or (reference.integer(end, cap) and end > attestor["valid_from"]))
    demand(header["kid"] == attestor["key_id"])
    demand(payload["key_id"] == subject_id and unb64(payload["public_key"]) == subject_raw)
    attestor_fingerprint = reference.fingerprint(attestor_raw, "es256")
    subject_fingerprint = reference.fingerprint(subject_raw, "es256")
    demand(subject_id != attestor["key_id"] and subject_fingerprint != attestor_fingerprint)
    demand(attestor["valid_from"] <= payload["nbf"] and (end == "unbounded" or payload["exp"] <= end))
    demand(payload["nbf"] <= now < payload["exp"])
    demand(reference.valid_signature(message, signature, attestor_raw, "es256"))
    return dict(version=1, attestor_key_id=header["kid"], subject_key_id=subject_id,
                attestor_key_fingerprint=attestor_fingerprint,
                subject_key_fingerprint=subject_fingerprint, role=payload["role"], jti=payload["jti"],
                nbf=payload["nbf"], exp=payload["exp"], verification="signature_and_window",
                trust="not_evaluated")


def outcome(compact, profile, overrides, limits):
    try:
        bounds = reference.effective(limits, reference.CA_MAX)
        header, payload, message, signature = parse(compact, bounds)
        decoded = dict(payload)
        decoded["version"] = decoded.pop("v")
        decoded.update(attestor_key_id=header["kid"], verification="not_evaluated")
    except (ValueError, TypeError):
        return dict(decode="invalid", verify="invalid")
    try:
        facts = checked_facts(header, payload, message, signature, profile, overrides, bounds)
    except (ValueError, TypeError):
        facts = "invalid"
    return dict(decode=decoded, verify=facts)


def signing_input(compact, kind=KIND):
    head, body, _ = compact.split(".")
    return dict(kind=kind, protected_segment=head, payload_segment=body, message=head + "." + body)


def producer_fields(header, payload):
    return {name: value for name, value in payload.items() if name != "v"} | {
        "attestor_key_id": header["kid"]
    }


def check_assembly(value, signature, limits):
    try:
        bounds = reference.effective(limits, reference.CA_MAX)
        proposed = value["protected_segment"] + "." + value["payload_segment"]
        demand(value["kind"] == KIND and value["message"] == proposed)
        compact = proposed + "." + signature
        *_, raw_signature = parse(compact, bounds)
        demand(reference.scalar_valid(raw_signature))
        return compact
    except (ValueError, TypeError):
        return "invalid"


def noncanonical_b64(segment):
    spare_bits = {2: 4, 3: 2}[len(segment) % 4]
    last = B64_ALPHABET.index(segment[-1])
    demand(last % (1 << spare_bits) == 0)
    return segment[:-1] + B64_ALPHABET[last + 1]


def verified_foreign(name, typ, compact, public, alg=None, major=None, **extra):
    header_segment, payload_segment, signature_segment = compact.split(".")
    header = json.loads(unb64(header_segment))
    payload = json.loads(unb64(payload_segment))
    actual_alg = header["alg"]
    demand(header["typ"] == typ and (alg is None or actual_alg == alg))
    if major is not None:
        demand(payload["v"] == major)
    suite = {"ES256": "es256", "EdDSA": "eddsa"}[actual_alg]
    demand(reference.valid_signature((header_segment + "." + payload_segment).encode(),
                                     unb64(signature_segment), unb64(public), suite))
    return dict(id=name, foreign=compact, **extra)


def proof_key(compact):
    jwk = json.loads(unb64(compact.split(".")[0]))["jwk"]
    if jwk["kty"] == "EC":
        return b64(b"\x04" + unb64(jwk["x"]) + unb64(jwk["y"]))
    return jwk["x"]


def approval_foreign(keys):
    # Reuse the independent approval author and verifier. This also checks the record,
    # content digest and trust snapshot for both signed representations.
    desc = (reference.ROOT / "spec/profiles/bap-action-approval-v1.descriptor.json").read_bytes()
    digest = b64(sha(reference.APPROVAL.encode() + b"\0" + desc))
    record = dict(v=1, action="read", subject="subject-é", request_id="request",
                  approver_role="reviewer", resources=["field-é", "field-\ue000"],
                  revision_digest=b64(sha(b"fixture revision")))
    payload = dict(v=1, jti="event", iss="issuer", aud="executor", sub=record["request_id"],
                   profile=reference.APPROVAL, profile_digest=digest,
                   content_digest=reference.content_digest(canonical(record)),
                   gen=1, prev=b64(bytes(32)), iat=10, nbf=15, exp=40)
    items = reference.approval_vectors(keys, record, payload, digest)["approval-cases.json"]
    for suite in ("eddsa", "es256"):
        item = next(case for case in items if case["id"] == suite + "-verified")
        key = item["context"]["snapshot"]["entries"][0]["key"]["public_key"]
        yield verified_foreign("action-approval-" + suite, reference.HEADERS[suite]["typ"],
                               item["compact"], key, record=item["record"], context=item["context"])


def foreign_cases(keys):
    # The independent generator verifies the original signature with the fixture's
    # public key. The source corpus supplies the positive profile verdict for each
    # reused compact. Proof keys come from their protected JWK.
    for major in (1, 2, 3):
        base = f"v{major}/corpus/cases/"
        files = [
            ("grant", "ba+cap", "grant-verify/verify.json", lambda c: c["public_key"]),
            ("proof", "dpop+jwt", "proof-decode/decode.json", lambda c: proof_key(c["compact"])),
            ("anchor", "ba+chain-anchor", "boundary-anchor/verify.json",
             lambda c: c["key"]["public_key"]),
            ("transition", "ba+key-transition", "key-transition/verify.json",
             lambda c: c["current_key"]["public_key"]),
        ]
        for name, typ, path, public in files:
            item = saved_case(base + path, lambda c: c["expected"]["verdict"] == "valid")["input"]
            yield verified_foreign(f"v{major}-{name}", typ, item["compact"], public(item), major=major)

    proof_cases = [
        ("loopback", "ba+loopback-proof", "local-loopback-http/v1/proof-cases.json",
         lambda c: c["envelope_local"]),
        ("detached-artifact", "ba+artifact-proof", "detached-artifact/proof-cases.json",
         lambda c: c["expected"]["verify"] == "valid"),
        ("permission-answer", "ba+permission-answer-proof", "permission-answer/proof-cases-1.json",
         lambda c: c["expected"]["verify"] == "valid"),
    ]
    for name, typ, path, good in proof_cases:
        compact = saved_case("application-profiles/" + path, good)["compact"]
        yield verified_foreign(name, typ, compact, proof_key(compact))

    base = "application-profiles/offline-grant/"
    meta = read(base + "profile.json")
    compact = saved_case(base + "cases.json", lambda c: c["verify"])["compact"]
    yield verified_foreign("offline-grant", "ba+cap-offline", compact, meta["root_public_key"])

    base = "application-profiles/delegated-grant/"
    delegation = saved_case(base + "cases.json", lambda c: c["verify"] is True)["grants"]
    delegated = delegation[-1]
    leaf = json.loads(unb64(delegation[-2].split(".")[1]))
    signer = proof_key(delegated)
    demand(reference.fingerprint(unb64(signer), "eddsa") == leaf["cnf"]["jkt"])
    yield verified_foreign("delegated-grant", "ba+cap-delegated", delegated, signer)

    role = "attestation-profiles/role-attestation/v1/"
    case = saved_case(role + "attestation-cases.json", lambda c: c["verify"])
    yield verified_foreign("role-attestation", "ba+role-attestation", case["compact"],
                           read(role + "profile.json")["attestor"]["public_key"])

    custody = "attestation-profiles/holder-custody-attestation/v1/"
    case = saved_case(custody + "attestation-cases.json", lambda c: isinstance(c["expected"]["verify"], dict))
    yield verified_foreign("holder-custody", "ba+holder-custody-attestation", case["compact"],
                           read(custody + "profile.json")["attestor"]["public_key"])

    profiles = [
        ("ca1", "ba+content-assertion", "content-assertion/v1/",
         "assertion-structure-cases.json", "attestors", "attestor"),
        ("signed-response", "ba+signed-response", "signed-response-http/v1/",
         "response-structure-cases.json", "responders", "responder"),
        ("budget-window", "ba+budget-window", "budget-window/v1/",
         "attestation-structure-cases.json", "attestors", "attestor"),
    ]
    for name, typ, directory, filename, key_map, key_name in profiles:
        path = "attestation-profiles/" + directory
        meta = read(path + "profile.json")
        case = saved_case(path + filename, lambda c: c["expected"]["verify"] == "valid")
        compact = case["compact"]
        kid = json.loads(unb64(compact.split(".")[0]))["kid"]
        key = next(key for key in meta[key_map].values() if key["key_id"] == kid)
        demand(case.get(key_name) is None or key == meta[key_map][case[key_name]])
        yield verified_foreign(name, typ, compact, key["public_key"])

    es256 = "attestation-profiles/content-assertion-es256/v1/assertion-verification-cases.json"
    case = saved_case(es256, lambda c: c["id"] == "verified")
    yield verified_foreign("ca-es256", "ba+content-assertion-es256", case["compact"],
                           case["context"]["attestor"]["public_key"])

    base = "attestation-profiles/budget-assertion/"
    case = saved_case(base + "cases.json", lambda c: c["verify"])
    kid = json.loads(unb64(case["compact"].split(".")[0]))["kid"]
    key = next(key for key in case["root_keys"] if key["key_id"] == kid)
    yield verified_foreign("budget-assertion", "ba+budget-assertion", case["compact"], key["public_key"])

    meta = read("attestation-profiles/session-bounds/profile.json")
    yield verified_foreign("session-bounds", "ba+session-bounds", meta["bounds_statement"],
                           meta["statement_expected"]["trusted_issuer"]["public_key"])
    yield verified_foreign("enforcement-acknowledgment", "ba+enforcement-acknowledgment",
                           meta["enforcement_acknowledgment"],
                           meta["acknowledgment_expected"]["trusted_host"]["public_key"])

    yield from approval_foreign(keys)


def make_cases(profile, keys, subject_raw):
    cases = []
    attestor_raw = unb64(profile["attestor"]["public_key"])
    ed_raw = reference.public_bytes(keys["eddsa"].public_key(), "eddsa")
    header = dict(alg="ES256", typ=TYPE, kid=profile["attestor"]["key_id"])
    payload = dict(v=1, jti="role-é", key_id=profile["subject"]["key_id"],
                   public_key=b64(subject_raw), role="issuer", nbf=10, exp=40)

    def signed(h=header, p=payload, suite="es256"):
        return reference.signed(keys[suite], suite, h, p)

    valid = signed()
    sig = unb64(valid.rsplit(".", 1)[1])
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")

    def attestation(case_id, compact=valid, decode=True, verify=False, overrides=None, bounds=None):
        expected = outcome(compact, profile, overrides or {}, bounds or {})
        demand((isinstance(expected["decode"], dict), isinstance(expected["verify"], dict)) ==
               (decode, verify) or print("unexpected case verdict", case_id))
        case = dict(id=case_id, kind="attestation", compact=compact, expected=expected)
        if overrides is not None:
            case["expected_overrides"] = overrides
        if bounds is not None:
            case["bounds"] = bounds
        cases.append(case)

    attestation("valid-issuer", verify=True)
    holder = payload | {"role": "holder"}
    holder_compact = signed(p=holder)
    attestation("valid-holder", holder_compact, verify=True)
    attestation("at-not-before", overrides={"now": 10}, verify=True)
    attestation("last-valid-second", overrides={"now": 39}, verify=True)
    attestation("before-not-before", overrides={"now": 9})
    attestation("at-exclusive-expiration", overrides={"now": 40})
    attestation("after-expiration", overrides={"now": 41})
    attestation("attestor-start-equality", overrides={"attestor_valid_from": 10}, verify=True)
    attestation("attestor-end-equality", overrides={"attestor_valid_before": 40}, verify=True)
    attestation("attestor-start-too-late", overrides={"attestor_valid_from": 11})
    attestation("attestor-end-too-early", overrides={"attestor_valid_before": 39})
    attestation("attestor-unbounded-end", overrides={"attestor_valid_before": "unbounded"}, verify=True)
    attestation("wrong-attestor-id", overrides={"attestor_key_id": "other-attestor"})
    wrong_key = saved_case("v3/corpus/cases/grant-verify/verify.json",
                           lambda c: c["expected"]["verdict"] == "valid")["input"]["public_key"]
    demand(wrong_key not in (b64(attestor_raw), b64(subject_raw)))
    attestation("wrong-attestor-key", overrides={"attestor_sec1": wrong_key})
    attestation("wrong-subject-id", overrides={"subject_key_id": "other-subject"})
    attestation("wrong-subject-key", overrides={"subject_sec1": wrong_key})
    attestation("self-by-id", signed(p=payload | {"key_id": header["kid"]}),
                overrides={"subject_key_id": header["kid"]})
    attestation("self-by-key", signed(p=payload | {"public_key": b64(attestor_raw)}),
                overrides={"subject_sec1": b64(attestor_raw)})

    contexts = [
        ("attestor-window-equal", {"attestor_valid_from": 10, "attestor_valid_before": 10}),
        ("attestor-window-reversed", {"attestor_valid_from": 10, "attestor_valid_before": 9}),
        ("attestor-start-out-of-range", {"attestor_valid_from": -M - 1}),
        ("attestor-end-out-of-range", {"attestor_valid_before": M + 1}),
        ("attestor-start-float", {"attestor_valid_from": 0.5}),
        ("attestor-end-float", {"attestor_valid_before": 60.5}),
        ("now-float", {"now": 20.5}),
        ("now-out-of-range", {"now": M + 1}),
        ("expected-empty-subject-id", {"subject_key_id": ""}),
        ("expected-illegal-attestor-id", {"attestor_key_id": "a:b"}),
    ]
    for name, overrides in contexts:
        attestation(name, overrides=overrides)

    for part, value in (("header", header), ("payload", payload)):
        def malformed(name, modified):
            compact = signed(h=modified) if part == "header" else signed(p=modified)
            attestation(part + "-" + name, compact, decode=False)

        for field in value:
            malformed("missing-" + field, {name: val for name, val in value.items() if name != field})
            malformed("null-" + field, value | {field: None})
        malformed("unknown-member", value | {"unknown": True})
        wire = canonical(value)
        malformed("duplicate-member", b'{' + wire[1:-1] + b',' + wire[1:])
        malformed("whitespace", b" " + wire)
        malformed("noncanonical-order", json.dumps(dict(reversed(sorted(value.items()))),
                                                     ensure_ascii=False, separators=(",", ":")).encode())
        malformed("not-an-object", b"[]")
        malformed("invalid-utf8", b'{"a":"\xff"}')

    for value in ("EdDSA", "HS256", "none", "es256"):
        attestation("wrong-alg-" + value, signed(h=header | {"alg": value}), decode=False)
    eddsa_confusion = signed(p=payload | {"jti": "wrong-suite"}, suite="eddsa")
    # This signature fits ES256's structural range, so the wrong equation is decisive.
    demand(reference.scalar_valid(unb64(eddsa_confusion.rsplit(".", 1)[1])))
    attestation("eddsa-signed-with-es256-header", eddsa_confusion)
    attestation("eddsa-header-and-signature", signed(h=header | {"alg": "EdDSA"}, suite="eddsa"),
                decode=False)
    for value in ("ba+role-attestation", "ba+cap", "BA+ROLE-ATTESTATION-ES256"):
        attestation("wrong-typ-" + value, signed(h=header | {"typ": value}), decode=False)

    for field in ("kid", "key_id", "jti"):
        is_header = field == "kid"
        limit = 512 if field == "jti" else 128
        for name, value in (("empty", ""), ("too-long", "a" * (limit + 1)),
                            ("illegal", "https://[bad]/" if field == "jti" else "a:b"),
                            ("at-limit", "a" * limit)):
            changed = signed(h=header | {field: value}) if is_header else signed(p=payload | {field: value})
            overrides = {"attestor_key_id" if is_header else "subject_key_id": value} if field != "jti" else {}
            allowed = name == "at-limit"
            attestation(field + "-" + name, changed, decode=allowed, verify=allowed, overrides=overrides)

    for field, variants in {
        "v": [("wrong", 2), ("float", 1.0), ("string", "1"), ("boolean", True)],
        "role": [("empty", ""), ("unknown", "approver"), ("upper", "ISSUER")],
        "nbf": [("float", 10.0), ("string", "10"), ("below-minimum", -M - 1),
                ("at-exp", 40), ("after-exp", 41)],
        "exp": [("float", 40.0), ("string", "40"), ("above-maximum", M + 1)],
    }.items():
        for suffix, variant in variants:
            attestation(field + "-" + suffix, signed(p=payload | {field: variant}), decode=False)
    attestation("numeric-magnitude-boundaries", signed(p=payload | {"nbf": -M, "exp": M}),
                overrides={"attestor_valid_from": -M, "attestor_valid_before": M, "now": -M}, verify=True)
    zero_json = canonical(payload | {"nbf": 0}).replace(b'"nbf":0', b'"nbf":-0')
    attestation("negative-zero", signed(p=zero_json), decode=False)

    invalid_points = [
        ("ed25519", ed_raw), ("short", subject_raw[:-1]), ("long", subject_raw + b"\0"),
        ("compressed", bytes([2 | (subject_raw[-1] & 1)]) + subject_raw[1:33]),
        ("infinity", b"\0"), ("wrong-prefix", b"\x06" + subject_raw[1:]),
        ("off-curve", b"\x04" + bytes(64)),
        ("x-at-prime", b"\x04" + P.to_bytes(32, "big") + subject_raw[33:]),
        ("y-at-prime", subject_raw[:33] + P.to_bytes(32, "big")),
    ]
    for name, key in invalid_points:
        encoded = b64(key)
        attestation("payload-key-" + name, signed(p=payload | {"public_key": encoded}), decode=False)
        attestation("attestor-key-" + name, overrides={"attestor_sec1": encoded})
        attestation("expected-subject-key-" + name, overrides={"subject_sec1": encoded})
    for name, public in (("empty", ""), ("padded", b64(subject_raw) + "="),
                         ("noncanonical", noncanonical_b64(b64(subject_raw))),
                         ("non-url", "+" + b64(subject_raw)[1:])):
        attestation("payload-key-" + name, signed(p=payload | {"public_key": public}), decode=False)

    head, body, signature = valid.split(".")
    for part, index in (("protected", 0), ("payload", 1), ("signature", 2)):
        segments = [head, body, signature]
        for name, value in (("padding", segments[index] + "="), ("empty", ""),
                            ("standard-base64", "+" + segments[index][1:])):
            altered = list(segments)
            altered[index] = value
            attestation(part + "-segment-" + name, ".".join(altered), decode=False)
    attestation("noncanonical-signature-segment", head + "." + body + "." + noncanonical_b64(signature), decode=False)
    attestation("extra-segment", valid + ".eA", decode=False)
    attestation("missing-segment", head + "." + body, decode=False)
    header_tamper = b64(canonical(header | {"kid": "other-attestor"}))
    attestation("signed-header-tamper", header_tamper + "." + body + "." + signature,
                overrides={"attestor_key_id": "other-attestor"})
    payload_tamper = b64(canonical(payload | {"role": "holder"}))
    attestation("signed-payload-tamper", head + "." + payload_tamper + "." + signature)
    attestation("signature-tamper", reference.replace_sig(valid, sig[:32] + (s % (N // 2) + 1).to_bytes(32, "big")))

    signatures = [("exact-signing-input", sig),
                  ("width-short", sig[:-1]), ("width-long", sig + b"\0"),
                  ("der", utils.encode_dss_signature(r, s))]
    for name, left, right in [
        ("r-zero", 0, s), ("r-one", 1, s), ("r-last", N - 1, s), ("r-order", N, s),
        ("s-zero", r, 0), ("s-one", r, 1), ("s-order", r, N),
        ("s-half", r, N // 2), ("s-above-half", r, N // 2 + 1),
        ("high-s", r, N - s),
    ]:
        signatures.append((name, left.to_bytes(32, "big") + right.to_bytes(32, "big")))

    def assembly(case_id, value, signature, good, bounds=None, producer=None):
        encoded = b64(signature)
        expected = check_assembly(value, encoded, bounds or {})
        demand((expected != "invalid") == good or print("unexpected assembly verdict", case_id))
        case = dict(id=case_id, kind="assembly", signing_input=value, signature=encoded, expected=expected)
        if bounds is not None:
            case["bounds"] = bounds
        if producer is not None:
            case["producer"] = producer
        cases.append(case)

    fields = producer_fields(header, payload)
    signing = signing_input(valid)
    for name, raw_signature in signatures:
        if name != "exact-signing-input":
            attestation("signature-" + name, reference.replace_sig(valid, raw_signature),
                        decode=len(raw_signature) == 64)
        assembly("assembly-" + name, signing, raw_signature,
                 reference.scalar_valid(raw_signature), producer=fields if name == "exact-signing-input" else None)

    for field, length in [
        ("anchor_bytes", len(valid)), ("compact_bytes", len(valid)),
        ("encoded_segment_bytes", max(map(len, (head, body, signature)))),
        ("decoded_segment_bytes", max(map(len, map(unb64, (head, body, signature))))),
        ("json_bytes", max(len(unb64(head)), len(unb64(body)))),
        ("jcs_bytes", max(len(unb64(head)), len(unb64(body)))),
        ("object_members", len(payload)), ("total_nodes", len(payload) + 1),
        ("key_bytes", len("public_key")), ("string_bytes", len(payload["public_key"])),
        ("number_lexeme_bytes", len(str(payload["exp"]))),
    ]:
        for name, cap in (("exact", length), ("short-by-one", length - 1)):
            good = name == "exact"
            bounds = {field: cap}
            case_id = field + "-" + name
            attestation(case_id, decode=good, verify=good, bounds=bounds)
            assembly("assembly-" + case_id, signing, sig, good, bounds=bounds,
                     producer=fields if good else None)

    for name, limits in (
        ("zero-anchor", {"anchor_bytes": 0}),
        ("widened-compact", {"compact_bytes": 65_537}),
        ("unknown", {"unknown": 1}),
    ):
        attestation("bounds-" + name, decode=False, bounds=limits)
        assembly("assembly-bounds-" + name, signing, sig, False, bounds=limits)

    holder_signature = unb64(holder_compact.rsplit(".", 1)[1])
    assembly("assembly-exact-holder", signing_input(holder_compact), holder_signature, True,
             producer=producer_fields(header, holder))

    for kind in ("role_attestation", "content_assertion_es256", "grant"):
        assembly("assembly-foreign-kind-" + kind, signing | {"kind": kind}, sig, False)
    assembly("assembly-inconsistent-message", signing | {"message": head + "." + head}, sig, False)
    assembly("assembly-wrong-header", signing_input(signed(h=header | {"typ": "ba+role-attestation"})), sig, False)
    assembly("assembly-invalid-subject", signing_input(signed(p=payload | {"public_key": b64(ed_raw)})), sig, False)

    for case in foreign_cases(keys):
        demand(outcome(case["foreign"], profile, {}, {}) == dict(decode="invalid", verify="invalid"))
        cases.append(case | dict(kind="separation", candidate=valid, expected="both_reject"))
    return cases


def prove_existing_verdict_contract():
    root = "attestation-profiles/content-assertion-es256/v1/"
    index = read(root + "index.json")
    rows = [[entry["path"] + "/" + case["id"], case["expected"]]
            for entry in index["files"] if "cases" in entry for case in read(root + entry["path"])]
    digest = sha(canonical(rows)).hex()
    demand(digest == index["elixir_verdict_sha256"] == index["verdict_sha256"])
    # Also reproduce the published manifest projection, including index identity and case count.
    manifest = read("verdict-digests.json")["corpora"][root.rstrip("/")]
    demand(manifest == dict(case_count=len(rows), sdk_owned_case_count=0,
                            index_sha256_base64url=b64(sha((reference.CORPORA / root / "index.json").read_bytes())),
                            verdict_digest_sha256_base64url=b64(bytes.fromhex(digest))))
    print("Reproduced ES256 content assertion verdict digest:", digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--write", action="store_true")
    modes.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    prove_existing_verdict_contract()
    keys = reference.fixture_keys()
    public = reference.public_bytes(keys["es256"].public_key(), "es256")
    rotated = saved_case("authenticated-operations/signed-successor-cases.json",
                         lambda c: c["successor"]["context"]["attestor"]["key_id"] == "lineage-rotated")
    subject = rotated["successor"]["context"]["attestor"]["public_key"]
    demand(subject != b64(public))
    denied = (reference.ROOT / "lib/bounded_authority_protocol/conformance.ex").read_text()
    for key in (public, unb64(subject)):
        demand(reference.fingerprint(key, "es256") in denied)
    profile = dict(profile=PROFILE, revision=1, now=20,
                   attestor=dict(key_id="attestor-rae-1", public_key=b64(public),
                                 valid_from=0, valid_before=60),
                   subject=dict(key_id="subject-rae-1", public_key=subject))
    cases = make_cases(profile, keys, unb64(subject))
    counts = dict(Counter(case["kind"] for case in cases))
    profile["case_counts"] = counts
    reference.freeze(ROOT, PROFILE, {"profile.json": profile, CASES: cases}, args.verify)
    print("Case counts:", counts)


if __name__ == "__main__":
    main()
