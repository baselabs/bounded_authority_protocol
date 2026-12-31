#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate approval and effect examples independently of the protocol implementations.

The fixtures use only integer JSON numbers. Object members sort by UTF-16 code unit.
Refresh ephemeral keys with --refresh-signatures. The retained inputs are public
keys and signatures indexed by the recomputed message digest. A normal build
reconstructs every message and verifies its signature before deriving corpus bytes.
"""

import argparse
import base64
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "scripts/build_approval_document_corpus.py"
SIGNATURES = "conformance/generators/approval-document-signatures.json"
PROFILES = ROOT / "priv/conformance/application-profiles"
PREFIX = "io.bounded-authority/"
DOCUMENT = PREFIX + "approval-document"
ANSWER = PREFIX + "approval-answer"
STATEMENT = PREFIX + "effect-statement"
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
NONCE = bytes(range(32))
CREDENTIAL_ID = b"credential-1"
RP = "example.test"
ORIGIN = "https://" + RP
CONTEXT = dict(domain="example", environment="test", realm="main", application="records")
WHO = "reviewer-1"
KEY_ID = "issuer-1"
DIGEST = sha256(b"fixture").digest()


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def digest(value):
    return sha256(value).digest()


def canonical(value):
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return b"{" + b",".join(canonical(key) + b":" + canonical(value[key]) for key in keys) + b"}"
    if isinstance(value, list):
        return b"[" + b",".join(map(canonical, value)) + b"]"
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def unb64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class FixtureKeys:
    """Replay public signing inputs or refresh them with in-memory fixture keys."""

    algorithms = {
        "passkey": ("es256", None, None),
        "other-passkey": ("es256", None, None),
        **{f"rsa-{bits}-{exponent}": ("rs256", bits, exponent)
           for bits, exponent in [(2040, 65537), (2047, 65537), (2048, 3), (2048, 65537), (4096, 65537)]},
        "attestor-1": ("eddsa", None, None),
        "attestor-2": ("eddsa", None, None),
    }

    def __init__(self, refresh):
        self.private = {}
        self.records = {} if refresh else json.loads((ROOT / SIGNATURES).read_bytes())
        self.used = set()
        self.refresh = refresh

    def record(self, name):
        if name not in self.records and self.refresh:
            algorithm, size, exponent = self.algorithms[name]
            if algorithm == "es256":
                key = ec.generate_private_key(ec.SECP256R1())
                public = dict(algorithm=algorithm, point=b64(key.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)))
            elif algorithm == "rs256":
                key = rsa.generate_private_key(public_exponent=exponent, key_size=size)
                modulus = key.public_key().public_numbers().n.to_bytes((size + 7) // 8, "big")
                public = dict(algorithm=algorithm, modulus=b64(modulus), exponent=exponent)
            else:
                key = ed25519.Ed25519PrivateKey.generate()
                public = dict(algorithm=algorithm, key=b64(key.public_key().public_bytes_raw()))
            self.private[name] = key
            self.records[name] = dict(public=public, signatures={})
        return self.records[name]

    def public(self, name):
        return self.record(name)["public"]

    def sign(self, name, message):
        record = self.record(name)
        public = record["public"]
        algorithm = public["algorithm"]
        identity = digest(message).hex()
        signatures = record["signatures"]
        self.used.add((name, identity))
        if self.refresh and identity not in signatures:
            key = self.private[name]
            if algorithm == "es256":
                r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
                signature = encode_dss_signature(r, min(s, ORDER - s))
            elif algorithm == "rs256":
                signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
            else:
                signature = key.sign(message)
            signatures[identity] = b64(signature)

        signature = unb64(signatures[identity])
        if algorithm == "es256":
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(public["point"]))
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        elif algorithm == "rs256":
            modulus = int.from_bytes(unb64(public["modulus"]), "big")
            key = rsa.RSAPublicNumbers(public["exponent"], modulus).public_key()
            key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            ed25519.Ed25519PublicKey.from_public_bytes(unb64(public["key"])).verify(signature, message)
        return signature

    def finish(self):
        if self.refresh:
            (ROOT / SIGNATURES).write_bytes(canonical(self.records) + b"\n")
        elif self.used != {(name, identity) for name, record in self.records.items()
                           for identity in record["signatures"]}:
            raise ValueError("Unused signatures in the approval fixture inputs")



def projection(value):
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["boolean", value]
    if isinstance(value, int):
        return ["integer", value]
    if isinstance(value, str):
        return ["string", value]
    if isinstance(value, list):
        return ["array", list(map(projection, value))]
    return ["object", {key: projection(child) for key, child in value.items()}]


def invocation(major, operation, arguments):
    return digest(f"BAP{major}-REQUEST".encode() + b"\0" + canonical([operation, projection(arguments)]))


def document_digest(raw):
    return digest(b"BAP-APPROVAL-DOCUMENT\0DOCUMENT\0" + raw)


def challenge(inputs):
    return digest(b"BAP-APPROVAL-DOCUMENT\0CHALLENGE\0" + canonical(inputs))


def grant_digest(raw):
    return digest(b"BAP-EFFECT-STATEMENT\0GRANT\0" + raw)


def grant(major=1, aud="example", selectors=None):
    return dict(v=major, iss="issuer", jti="grant-1", aud=aud, iat=100, nbf=100, exp=200,
                cnf={"jkt": b64(DIGEST)}, operations=[
                    {"name": "read", "selectors": [{"kind": "all"}] if selectors is None else selectors}
                ])


def absent(operation="read"):
    return dict(operation=operation, kind="absent")


def document(payload, form=None, effects=None):
    return dict(v=1, profile=DOCUMENT, context=CONTEXT, requester="requester-1",
                initiator="initiator-1", basis={"kind": "authority_profile", "path": "read-policy"},
                profile_revision="policy-1", grant=payload, effects=[absent()] if effects is None else effects,
                form={"kind": "standing", "cap": None} if form is None else form, expires_at=200)


def one(payload, arguments=None):
    return dict(kind="one_operation", invocation=b64(invocation(payload["v"], "read", arguments or {})))


def equals(path, value):
    return dict(kind="equals", path=path, value=value)


def change(value, trail, replacement):
    result = deepcopy(value)
    parent = result
    for key in trail[:-1]:
        parent = parent[key]
    parent[trail[-1]] = replacement
    return result


def row(case_id, surface, fields, **expected):
    return dict(id=case_id, surface=surface, **fields,
                expected={"verdict": "valid" if expected else "invalid", **expected})


def invalid_document(case_id, value, **fields):
    raw = value if isinstance(value, bytes) else canonical(value)
    return row(case_id, "document", {"document": b64(raw), **fields})


def valid_document(case_id, doc, arguments=None):
    raw = canonical(doc)
    payload = doc["grant"]
    grant_bytes = canonical(payload)
    header = dict(alg="ES256" if payload["v"] == 3 else "EdDSA", kid=KEY_ID, typ="ba+cap")
    signing = b64(canonical(header)) + "." + b64(grant_bytes)
    expected = dict(grant_payload=b64(grant_bytes), digest=b64(document_digest(raw)), signing_input=signing)
    if arguments is not None:
        expected["invocation"] = b64(invocation(payload["v"], "read", arguments))
    return row(case_id, "document",
               dict(document=b64(raw), key_id=KEY_ID, arguments=arguments), **expected)


def document_cases():
    for major in (1, 2, 3):
        for label, aud in [("string", "example"), ("array", ["example"])]:
            payload = grant(major, aud)
            yield valid_document(f"one-v{major}-aud-{label}", document(payload, one(payload)), {})
            yield valid_document(f"standing-v{major}-aud-{label}", document(payload))
    arguments = {"nested": {"": 3, "array": [1, {"field": None}], "empty": {}}, "plain": None}
    exact = [equals(["nested"], arguments["nested"]), equals(["plain"], None)]
    for label, selectors in [
        ("ancestor-coverage", exact),
        ("uncovered-nested-leaf", [equals(["nested", "array"], arguments["nested"]["array"]),
                                   equals(["nested", "empty"], {}), equals(["plain"], None)]),
        ("uncovered-array", [equals(["nested", "empty"], {}), equals(["plain"], None)]),
        ("uncovered-empty-object", [equals(["nested", "array"], arguments["nested"]["array"]),
                                    equals(["plain"], None)]),
        ("selector-mismatch", [equals(["nested"], {}), equals(["plain"], None)]),
        ("all-with-nonempty-arguments", [{"kind": "all"}]),
    ]:
        raw = b64(canonical(grant(selectors=selectors)))
        inputs = dict(grant_payload=raw, arguments=arguments, operation="read")
        expected = {"invocation": b64(invocation(1, "read", arguments))} if selectors == exact else {}
        yield row(label, "invocation", inputs, **expected)
    for major in (2, 3):
        payload = grant(major, selectors=[equals(["count"], 2), dict(kind="lte", path=["count"], value=3),
                                          dict(kind="gte", path=["count"], value=1)])
        yield valid_document(f"one-v{major}-ranges", document(payload, one(payload, {"count": 2})), {"count": 2})
    payload = grant(selectors=[equals(["field"], 3)])
    for label, args, operation in [("empty-with-equals", {}, "read"), ("scalar-arguments", 3, "read"),
                                   ("different-operation", {"field": 3}, "write")]:
        yield row(label, "invocation", dict(grant_payload=b64(canonical(payload)), arguments=args, operation=operation))
    base = document(grant(), one(grant()))
    for label, trail, value in [
        ("version", ("v",), 2), ("profile", ("profile",), ANSWER),
        ("context-extra", ("context", "extra"), "x"), ("requester-control", ("requester",), "a\x7f"),
        ("initiator-type", ("initiator",), 0), ("profile-revision-empty", ("profile_revision",), ""),
        ("basis-kind", ("basis", "kind"), "other"), ("basis-extra", ("basis", "id"), "other"),
        ("grant-version", ("grant", "v"), 4), ("grant-extra", ("grant", "ba_offline"), {}),
        ("grant-unknown", ("grant", "unknown"), 1), ("grant-after-expiry", ("expires_at",), 199),
        ("effect-missing", ("effects",), []), ("effect-extra", ("effects",), [absent(), absent("write")]),
        ("effect-operation", ("effects", 0, "operation"), "write"),
        ("effect-absent-digest", ("effects", 0, "digest"), b64(DIGEST)),
        ("effect-zero", ("effects", 0), dict(operation="read", kind="statement", digest=b64(bytes(32)))),
        ("one-digest-padded", ("form", "invocation"), b64(DIGEST) + "="),
        ("one-digest-zero", ("form", "invocation"), b64(bytes(32))),
        ("one-extra", ("form", "extra"), None),
        ("one-one-of-selector", ("grant", "operations", 0, "selectors"),
         [dict(kind="one_of", path=["field"], values=[3])]),
        ("one-only-range", ("grant",), grant(3, selectors=[dict(kind="lte", path=["count"], value=3)])),
    ]:
        yield invalid_document(label, change(base, trail, value))
    two = deepcopy(base)
    two["grant"]["operations"].append(dict(name="write", selectors=[dict(kind="all")]))
    two["effects"].append(absent("write"))
    yield invalid_document("one-two-operations", two)
    two["form"] = dict(kind="standing", cap=None)
    yield valid_document("standing-two-operations", two)
    yield invalid_document("effect-reordered", {**two, "effects": list(reversed(two["effects"]))})
    yield invalid_document("effect-repeated", {**two, "effects": [absent(), absent()]})
    raw = canonical(base)
    yield invalid_document("doc-noncanonical", b" " + raw)
    yield invalid_document("doc-duplicate", raw.replace(b'"v":1}', b'"v":1,"v":1}'))
    yield invalid_document("doc-missing", {key: value for key, value in base.items() if key != "initiator"})
    yield valid_document("parent-basis-and-null-initiator",
                         {**base, "basis": dict(kind="parent_grant", id="parent-1"), "initiator": None}, {})
    cap = dict(window_seconds=1, max_count=1, sum_path=["sum"], max_sum=0, distinct_path=["group"],
               max_distinct=1, release_on_final_result=True)
    yield valid_document("full-cap", document(grant(), dict(kind="standing", cap=cap)))
    for label, values in [
        ("zero-window", dict(window_seconds=0)), ("zero-count", dict(max_count=0)),
        ("negative-sum", dict(max_sum=-1)), ("zero-distinct", dict(max_distinct=0)),
        ("sum-path-unpaired", dict(max_sum=None)), ("sum-value-unpaired", dict(sum_path=None)),
        ("distinct-path-unpaired", dict(max_distinct=None)), ("distinct-value-unpaired", dict(distinct_path=None)),
        ("empty-path", dict(sum_path=[])), ("empty-path-member", dict(distinct_path=[""])),
        ("cap-boolean", dict(release_on_final_result=0)), ("cap-unknown", dict(unknown=1)),
        ("cap-no-maximum", dict(max_count=None, sum_path=None, max_sum=None, distinct_path=None, max_distinct=None)),
    ]:
        yield invalid_document(label, document(grant(), dict(kind="standing", cap={**cap, **values})))
    yield invalid_document("tight-decoded-segment", base, limits={"decoded_segment_bytes": 160})
    yield invalid_document("tight-encoded-segment", base, limits={"encoded_segment_bytes": 160})
    huge = grant(selectors=[equals(["field"], ["x" * 8000] * 4)])
    yield invalid_document("grant-fits-document-only", document(huge))
    yield invalid_document("document-root-depth", base, limits={"depth": 5})
    yield invalid_document("document-root-nodes", base, limits={"total_nodes": 30})


def challenge_inputs(doc):
    return dict(action="approve", case_id="case-1", digest=b64(document_digest(canonical(doc))),
                nonce=b64(NONCE), revision=1, role="review", slot="slot-1")


def answer_cases(keys):
    base = document(grant(), one(grant()))
    inputs = challenge_inputs(base)
    yield row("challenge-approve", "challenge", dict(inputs=inputs), challenge=b64(challenge(inputs)))
    for label, fields in [
        ("challenge-empty-role", dict(role="")), ("challenge-unknown-action", dict(action="other")),
        ("challenge-revision-zero", dict(revision=0)), ("challenge-nonce-zero", dict(nonce=b64(bytes(32)))),
        ("challenge-digest-zero", dict(digest=b64(bytes(32)))), ("challenge-extra", dict(extra=1)),
    ]:
        yield row(label, "challenge", dict(inputs={**inputs, **fields}))
    no_next = object()

    def make(case_id, *, doc=base, inp=inputs, person=WHO, expected_updates=None, credential_updates=None,
             client_updates=None, client_raw=None, flags=5, tail=b"", counter=7, rp=RP,
             algorithm="es256", size=2048, exponent=65537, signature_change=None, answer_updates=None,
             valid=True, remove_credential=False, answer_transform=None):
        if inp is inputs and doc is not base:
            inp = challenge_inputs(doc)
        key_name = "passkey" if algorithm == "es256" else f"rsa-{size}-{exponent}"
        public = keys.public(key_name)
        credential = dict(credential_id=b64(CREDENTIAL_ID), person=person, public_key=public,
                          valid_from=100, valid_before=200)
        expected = dict(context=CONTEXT, person=WHO, rp_id=RP, origin=ORIGIN, time=100,
                        separation="required", credential={**credential, **(credential_updates or {})},
                        **{key: value for key, value in inp.items() if key != "digest"})
        expected.update(expected_updates or {})
        if remove_credential:
            del expected["credential"]
        auth_data = digest(rp.encode()) + bytes([flags]) + counter.to_bytes(4, "big") + tail
        client = dict(type="webauthn.get", challenge=b64(challenge(inp)), origin=ORIGIN)
        for name, value in (client_updates or {}).items():
            if value is no_next:
                del client[name]
            else:
                client[name] = value
        client_data = client_raw(client) if client_raw else canonical(client)
        message = auth_data + digest(client_data)
        signature = keys.sign(key_name, message)
        if signature_change:
            signature = signature_change(signature)
        answer = dict(v=1, profile=ANSWER, nonce=b64(NONCE), credential_id=b64(CREDENTIAL_ID),
                      authenticator_data=b64(auth_data), client_data_json=b64(client_data), signature=b64(signature))
        answer.update(answer_updates or {})
        answer_bytes = canonical(answer)
        if answer_transform:
            answer_bytes = answer_transform(answer_bytes)
        fields = dict(document=b64(canonical(doc)), answer=b64(answer_bytes), answer_expected=expected)
        facts = dict(digest=inp["digest"], action=inp["action"], sign_count=counter,
                     backup_eligible=bool(flags & 8), backed_up=bool(flags & 16))
        return row(case_id, "verify_answer", fields, **({"facts": facts, "challenge": b64(challenge(inp))} if valid else {}))

    yield make("es256-approve")
    holder = keys.public("attestor-1")["key"]
    thumbprint = digest(canonical(dict(crv="Ed25519", kty="OKP", x=holder)))
    guide_grant = dict(
        v=1, iss="records-issuer", jti="grant-42", aud=["records-service"],
        iat=100, nbf=100, exp=220, cnf={"jkt": b64(thumbprint)},
        operations=[{"name": "records.read", "selectors": [equals(["record_id"], "record-42")]}],
    )
    guide_doc = dict(
        v=1, profile=DOCUMENT,
        context=dict(domain="records", environment="production", realm="main", application="records-service"),
        requester="requester-1", initiator="initiator-1",
        basis=dict(kind="authority_profile", path="records.read"), profile_revision="policy-1",
        grant=guide_grant, effects=[absent("records.read")], expires_at=220,
        form=dict(kind="one_operation", invocation=b64(invocation(1, "records.read", {"record_id": "record-42"}))),
    )
    guide = make("how-to-passkey", doc=guide_doc, expected_updates=dict(context=guide_doc["context"]))
    yield {**guide, "holder_public_key": holder}
    yield make("es256-refuse", inp={**inputs, "action": "refuse"}, flags=0x3F, counter=0xFFFFFFFF)
    yield make("es256-high-s", signature_change=lambda sig: encode_dss_signature(
        decode_dss_signature(sig)[0], ORDER - decode_dss_signature(sig)[1]))
    yield make("rs256-2048", algorithm="rs256")
    yield make("rs256-4096", algorithm="rs256", size=4096)
    yield make("rs256-invalid-exponent", algorithm="rs256", exponent=3, valid=False)
    yield make("rs256-too-small", algorithm="rs256", size=2040, valid=False)
    yield make("rs256-2047-bits", algorithm="rs256", size=2047, valid=False)
    for label, modulus in [("rs256-too-large", b"\xff" * 513),
                           ("rs256-even", b"\xff" * 255 + b"\xfe"), ("rs256-leading-zero", b"\x00" + b"\xff" * 256)]:
        yield make(label, algorithm="rs256",
                   credential_updates=dict(public_key=dict(algorithm="rs256", modulus=b64(modulus), exponent=65537)),
                   valid=False)
    yield make("rs256-signature-short", algorithm="rs256", signature_change=lambda sig: sig[:-1], valid=False)
    yield make("rs256-signature-long", algorithm="rs256", signature_change=lambda sig: b"\0" + sig, valid=False)
    yield make("rs256-signature-value", algorithm="rs256", signature_change=lambda sig: b"\xff" * len(sig), valid=False)
    for label, mutate in [
        ("der-trailing", lambda sig: sig + b"\x00"),
        ("der-long-form", lambda sig: b"\x30\x81" + sig[1:]),
        ("der-negative", lambda _: b"\x30\x06\x02\x01\x80\x02\x01\x01"),
        ("der-padded", lambda sig: bytes([0x30, sig[1] + 1, 0x02, sig[3] + 1, 0]) + sig[4:]),
        ("der-zero", lambda _: encode_dss_signature(0, 1)),
        ("der-order", lambda _: encode_dss_signature(1, ORDER)),
    ]:
        yield make(label, signature_change=mutate, valid=False)
    for label, fields in [
        ("case", dict(case_id="case-2")), ("revision", dict(revision=2)), ("slot", dict(slot="slot-2")),
        ("role", dict(role="other")), ("action", dict(action="refuse")), ("person", dict(person="other")),
        ("nonce", dict(nonce=b64(DIGEST))), ("expected-rp", dict(rp_id="other.test")),
        ("expected-origin", dict(origin="https://other.test")), ("document-expired", dict(time=200)),
    ]:
        yield make("changed-" + label, expected_updates=fields, valid=False)
    for field in CONTEXT:
        yield make("changed-context-" + field, expected_updates=dict(context={**CONTEXT, field: "other"}),
                   valid=False)
    for label, trail, value in [
        ("requester", ("requester",), "other"), ("initiator", ("initiator",), "other"),
        ("grant", ("grant", "jti"), "other"),
        ("effect-entry", ("effects", 0), dict(operation="read", kind="statement", digest=b64(DIGEST))),
    ]:
        altered = change(base, trail, value)
        control = make("document-binding-control")
        yield {**control, "id": "changed-" + label, "document": b64(canonical(altered)),
               "expected": dict(verdict="invalid")}
    statement_base = {**base, "effects": [dict(operation="read", kind="statement", digest=b64(DIGEST))]}
    statement_answer = make("statement-entry-control", doc=statement_base)
    yield statement_answer
    yield {**statement_answer, "id": "changed-declared-absence", "document": b64(canonical(base)),
           "expected": dict(verdict="invalid")}
    yield make("credential-missing", remove_credential=True, valid=False)
    yield make("credential-id-mismatch", credential_updates=dict(credential_id=b64(b"other")), valid=False)
    yield make("credential-retired", credential_updates=dict(valid_before=100), valid=False)
    yield make("credential-not-yet-valid", credential_updates=dict(valid_from=101), valid=False)
    yield make("credential-unbounded", credential_updates=dict(valid_before=None))
    yield make("credential-valid-before-edge", expected_updates=dict(time=199))
    yield make("credential-off-curve", credential_updates=dict(
        public_key=dict(algorithm="es256", point=b64(b"\x04" + bytes(64)))), valid=False)
    yield make("credential-wrong-key", credential_updates=dict(public_key=keys.public("other-passkey")),
               valid=False)
    for label, doc in [("null-initiator", {**base, "initiator": None}),
                       ("same-initiator", {**base, "initiator": WHO}), ("same-requester", {**base, "requester": WHO})]:
        yield make(label + "-separated", doc=doc, valid=False)
        yield make(label + "-not-separated", doc=doc, expected_updates=dict(separation="not_required"))
    for label, fields in [
        ("type", dict(type="webauthn.create")), ("challenge", dict(challenge=b64(DIGEST))),
        ("padded-challenge", dict(challenge=b64(challenge(inputs)) + "=")), ("origin", dict(origin="https://other.test")),
        ("cross-origin", dict(crossOrigin=True)), ("cross-origin-type", dict(crossOrigin=0)),
        ("top-origin", dict(topOrigin=None)), ("missing-origin", dict(origin=no_next)),
    ]:
        yield make("client-" + label, client_updates=fields, valid=False)
    yield make("client-allowed-extras", client_updates=dict(crossOrigin=False, extra=[{"hello": 1}]),
               client_raw=lambda value: b" " + canonical(value))
    yield make("client-duplicate-top", client_raw=lambda value: b'{"type":"webauthn.get",' + canonical(value)[1:],
               valid=False)
    yield make("client-duplicate-nested", client_raw=lambda value: b'{"extra":{"x":1,"x":1},' + canonical(value)[1:],
               valid=False)
    yield make("client-not-object", client_raw=lambda _: b"[]", valid=False)
    for size in (6144, 6145):
        yield make(f"client-data-{size}",
                   client_raw=lambda value: canonical(value) + b" " * (size - len(canonical(value))), valid=size == 6144)
        yield make(f"authenticator-data-{size}", flags=0x85, tail=b"x" * (size - 37), valid=size == 6144)
    for label, flags, tail in [
        ("user-not-present", 4, b""), ("user-not-verified", 1, b""), ("backup-ineligible", 0x15, b""),
        ("attested", 0x45, b"x"), ("no-extension-flag", 5, b"x"), ("empty-extension", 0x85, b""),
    ]:
        yield make(label, flags=flags, tail=tail, valid=False)
    yield make("extension-signed-not-interpreted", flags=0x85, tail=b"\xff")
    yield make("wrong-rp-hash", rp="other.test", valid=False)
    for label, fields in [
        ("answer-extra", dict(role="role")), ("answer-wrong-profile", dict(profile=DOCUMENT)),
        ("answer-nonce-zero", dict(nonce=b64(bytes(32)))), ("answer-credential-empty", dict(credential_id="")),
        ("answer-credential-large", dict(credential_id=b64(bytes(1024)))),
        ("answer-authenticator-short", dict(authenticator_data=b64(bytes(36)))),
        ("answer-client-empty", dict(client_data_json="")), ("answer-signature-empty", dict(signature="")),
        ("answer-signature-large", dict(signature=b64(bytes(513)))),
    ]:
        yield make(label, answer_updates=fields, valid=False)
    yield make("answer-noncanonical", answer_transform=lambda raw: b" " + raw, valid=False)
    yield make("answer-duplicate", answer_transform=lambda raw: raw.replace(b'"v":1}', b'"v":1,"v":1}'), valid=False)
    yield make("answer-missing", answer_transform=lambda raw: canonical(
        {key: value for key, value in json.loads(raw).items() if key != "v"}), valid=False)


def effect_cases(keys):
    first = "attestor-1"
    second = "attestor-2"
    payload = grant(2, ["example"])
    dual = deepcopy(payload)
    dual["operations"].append(dict(name="write", selectors=[dict(kind="all")]))

    def statement(operation, request):
        return dict(v=1, profile=STATEMENT, application=CONTEXT["application"], operation=operation,
                    request=request, target={"id": "target-1", "version": "version-1"},
                    preconditions=b64(DIGEST), purpose="review", effect="Read the records.\nReturn the result.")

    def sign(stmt, key, kid):
        content = canonical(stmt)
        claims = dict(v=1, jti="assertion-1", iss="attestor", aud="example", sub=payload["jti"],
                      profile=STATEMENT, profile_digest=b64(digest(STATEMENT.encode())),
                      content_digest=b64(digest(b"BAP1-CONTENT\0" + content)), gen=1, prev=b64(bytes(32)), iat=100, nbf=100, exp=200)
        header = dict(alg="EdDSA", kid=kid, typ="ba+content-assertion")
        message = b64(canonical(header)) + "." + b64(canonical(claims))
        compact = message + "." + b64(keys.sign(key, message.encode()))
        entry = dict(operation=stmt["operation"], kind="statement", digest=b64(digest(compact.encode())))
        return compact, entry

    def example(case_id, doc, stmt, compact, key, kid, valid=True, **updates):
        raw = canonical(doc)
        expected = dict(document_digest=b64(document_digest(raw)), issuer="attestor", audience="example",
                        purpose="review", time=100, attestor=dict(key_id=kid, valid_from=100, valid_before=200,
                                                                 public_key=keys.public(key)["key"]))
        fields = dict(document=b64(raw), content=b64(canonical(stmt)), assertion=compact,
                      statement_expected=expected)
        fields.update(updates)
        return row(case_id, "verify_effect", fields, **(dict(
            assertion_digest=b64(digest(compact.encode())), document_digest=expected["document_digest"],
            key_id=kid, profile_digest=b64(digest(STATEMENT.encode())), grant_digest=b64(grant_digest(canonical(doc["grant"])))
        ) if valid else {}))

    form = one(payload)
    once = statement("read", dict(kind="invocation", digest=form["invocation"]))
    compact, entry = sign(once, first, "attestor-1")
    doc = document(payload, form, [entry])
    base = example("invocation", doc, once, compact, first, "attestor-1")
    yield base
    standing = dict(kind="grant", digest=b64(grant_digest(canonical(dual))))
    read, write = statement("read", standing), statement("write", standing)
    read["preconditions"] = None
    read_compact, read_entry = sign(read, first, "attestor-1")
    write_compact, write_entry = sign(write, second, "attestor-2")
    grant_doc = document(dual, effects=[read_entry, write_entry])
    yield example("standing-read", grant_doc, read, read_compact, first, "attestor-1")
    yield example("standing-write", grant_doc, write, write_compact, second, "attestor-2")
    for label, trail, value in [
        ("application", ("application",), "other"), ("operation", ("operation",), "write"),
        ("request-kind", ("request", "kind"), "grant"), ("request-digest", ("request", "digest"), b64(DIGEST)),
        ("target", ("target", "id"), "target-2"), ("version", ("target", "version"), "version-2"),
        ("preconditions", ("preconditions",), None), ("purpose", ("purpose",), "other"),
        ("effect", ("effect",), "Different effect."), ("member-extra", ("extra",), None),
    ]:
        yield {**base, "id": "changed-" + label, "content": b64(canonical(change(once, trail, value))),
               "expected": dict(verdict="invalid")}
    for label, fields in [
        ("issuer", dict(issuer="other")), ("audience", dict(audience="other")), ("time", dict(time=200)),
        ("expected-purpose", dict(purpose="other")), ("document-digest", dict(document_digest=b64(DIGEST))),
        ("key", dict(attestor={**base["statement_expected"]["attestor"],
                              "public_key": keys.public(second)["key"]})),
    ]:
        yield {**base, "id": "changed-" + label, "statement_expected": {**base["statement_expected"], **fields},
               "expected": dict(verdict="invalid")}
    yield {**base, "id": "changed-document", "document": b64(canonical({**doc, "initiator": "other"})),
           "expected": dict(verdict="invalid")}
    yield example("declared-absence", document(payload, form), once, compact, first, "attestor-1", valid=False)
    yield example("other-operation", document(dual, effects=[absent(), dict(write_entry, digest=read_entry["digest"])]),
                  read, read_compact, first, "attestor-1", valid=False)
    yield {**base, "id": "content-noncanonical", "content": b64(b" " + canonical(once)),
           "expected": dict(verdict="invalid")}
    yield {**base, "id": "content-duplicate", "content": b64(canonical(once).replace(b'"v":1}', b'"v":1,"v":1}')),
           "expected": dict(verdict="invalid")}


def write(name, cases, check):
    path = PROFILES / name
    path.mkdir(parents=True, exist_ok=True)
    data = canonical(cases) + b"\n"
    index = dict(format=f"bap-{name}/1", case_count=len(cases),
                 counts={verdict: sum(case["expected"]["verdict"] == verdict for case in cases)
                         for verdict in ("valid", "invalid")},
                 files=[dict(path="cases.json", sha256=sha256(data).hexdigest(), bytes=len(data))],
                 sources={source: sha256((ROOT / source).read_bytes()).hexdigest()
                          for source in (SOURCE, SIGNATURES)})
    for filename, value in (("cases.json", data), ("index.json", canonical(index) + b"\n")):
        target = path / filename
        if check:
            if target.read_bytes() != value:
                raise ValueError(f"Corpus differs from generated bytes: {target.relative_to(ROOT)}")
        else:
            target.write_bytes(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify exact bytes without rewriting")
    mode.add_argument("--refresh-signatures", action="store_true", help="mint new ephemeral signatures")
    args = parser.parse_args()
    keys = FixtureKeys(args.refresh_signatures)
    approval = [*document_cases(), *answer_cases(keys)]
    effect = list(effect_cases(keys))
    keys.finish()
    write("approval-document", approval, args.check)
    write("effect-statement", effect, args.check)
    print(f"approval-document {len(approval)}, effect-statement {len(effect)}")


if __name__ == "__main__":
    main()
