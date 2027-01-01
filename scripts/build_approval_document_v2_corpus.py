#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate approval document revision 2 examples independently of the protocol implementations.

The revision 1 generator supplies the shared fixtures and encoders. Refresh ephemeral keys with
--refresh-signatures. The retained inputs are public keys and signatures indexed by the recomputed
message digest. A normal build reconstructs every message and verifies its signature before
deriving corpus bytes.
"""

import argparse
from hashlib import sha256
import json

import build_approval_document_corpus as fixtures
from build_approval_document_corpus import (
    ANSWER, CONTEXT, CREDENTIAL_ID, DIGEST, KEY_ID, NONCE, ORIGIN, PROFILES, ROOT, RP, WHO,
    absent, b64, canonical, challenge, challenge_inputs, change, digest, document, document_digest,
    grant, one, row, unb64,
)

SOURCE = "scripts/build_approval_document_v2_corpus.py"
SIGNATURES = "conformance/generators/approval-document-v2-signatures.json"
CORPUS = PROFILES / "approval-document-v2"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
TERMS = digest(canonical({"format": "example.terms/1", "maximum_per_day": 3}))
OTHER_TERMS = digest(canonical({"format": "example.terms/1", "maximum_per_day": 300}))

# The shared key store reads and writes the retained file that its module names.
fixtures.SIGNATURES = SIGNATURES


def with_terms(value, terms=TERMS):
    """Return the revision 2 form of a revision 1 document."""
    return {**value, "v": 2, "terms_digest": b64(terms)}


def refused(value, case_id, **fields):
    return {**value, "id": case_id, **fields, "expected": dict(verdict="invalid")}


def valid_document(case_id, doc, arguments=None, **fields):
    inputs = challenge_inputs(doc)
    result = fixtures.valid_document(case_id, doc, arguments)
    result.update(inputs=inputs, terms_digest=doc["terms_digest"], **fields)
    result["expected"].update(terms_digest=doc["terms_digest"], challenge=b64(challenge(inputs)))
    return result


def invalid_document(case_id, value, **fields):
    return fixtures.invalid_document(case_id, value, terms_digest=b64(TERMS), **fields)


def revision_1_document(case_id, value, valid, **fields):
    """Pass a document to the revision 1 functions."""
    result = fixtures.valid_document(case_id, value) if valid else fixtures.invalid_document(case_id, value)
    return {**result, "surface": "revision_1_document", "key_id": KEY_ID, **fields}


def document_cases():
    # Every revision 1 document rule applies to the same content in revision 2. The skipped rows
    # test raw bytes, the revision number or a large payload; the cases below cover those rules.
    skipped = {"version", "doc-noncanonical", "doc-duplicate", "grant-fits-document-only"}
    for source in fixtures.document_cases():
        if source["surface"] != "document" or source["id"] in skipped:
            continue
        doc = with_terms(json.loads(unb64(source["document"])))
        limits = {"limits": source["limits"]} if "limits" in source else {}
        if source["expected"]["verdict"] == "valid":
            yield valid_document(source["id"], doc, source["arguments"], **limits)
        else:
            yield invalid_document(source["id"], doc, **limits)

    first = document(grant(), one(grant()))
    base = with_terms(first)
    text = base["terms_digest"]
    for label, value in [
        ("zero", b64(bytes(32))), ("42-characters", text[:42]), ("44-characters", b64(TERMS + b"\x01")),
        ("padded", text + "="), ("trailing-bits", text[:42] + ALPHABET[ALPHABET.index(text[42]) | 1]),
        ("null", None), ("integer", 1), ("array", [text]), ("empty", ""),
    ]:
        yield invalid_document("terms-" + label, {**base, "terms_digest": value})
    yield invalid_document("terms-missing", {**first, "v": 2})
    yield invalid_document("revision-1-with-terms", {**base, "v": 1})
    yield invalid_document("revision-1", first)
    yield invalid_document("revision-3", {**base, "v": 3})
    yield invalid_document("revision-text", {**base, "v": "2"})
    yield invalid_document("unknown-member", {**base, "terms": "terms-1"})
    raw = canonical(base)
    yield invalid_document("doc-noncanonical", b" " + raw)
    yield invalid_document("doc-duplicate", raw.replace(b'"v":2}', b'"v":2,"v":2}'))
    # The same grant and content fit a limit in revision 1 and exceed it in revision 2.
    size = len(canonical(first))
    for name in ("json_bytes", "jcs_bytes"):
        label = name.replace("_", "-")
        yield revision_1_document(f"revision-1-fits-{label}", first, True, limits={name: size})
        yield invalid_document(f"revision-2-exceeds-{label}", base, limits={name: size})
        yield valid_document(f"revision-2-fits-{label}", base, {}, limits={name: len(raw)})


def revision_1_document_cases():
    for major in (1, 2, 3):
        payload = grant(major)
        for form, doc in [("one", document(payload, one(payload))), ("standing", document(payload))]:
            yield revision_1_document(f"revision-1-{form}-v{major}", doc, True)
            yield revision_1_document(f"revision-1-refuses-{form}-v{major}", with_terms(doc), False)
    doc = document(grant(), one(grant()))
    yield revision_1_document("revision-1-refuses-terms-member", {**with_terms(doc), "v": 1}, False)
    yield revision_1_document("revision-1-refuses-number-only", {**doc, "v": 2}, False)


def signing_cases():
    for major in (1, 2, 3):
        payload = grant(major)
        for form, doc in [("one", document(payload, one(payload))), ("standing", document(payload))]:
            doc = with_terms(doc)
            fields = dict(document=b64(canonical(doc)), key_id=KEY_ID)
            signing = fixtures.valid_document("", doc)["expected"]["signing_input"]
            yield row(f"signing-{form}-v{major}", "signing_input",
                      {**fields, "terms_digest": b64(TERMS)}, signing_input=signing)
            yield row(f"signing-{form}-v{major}-other-terms", "signing_input",
                      {**fields, "terms_digest": b64(OTHER_TERMS)})
    for label, value in [("missing", None), ("empty", b""), ("zero", bytes(32)),
                         ("short", TERMS[:31]), ("long", TERMS + b"\0")]:
        yield row("signing-terms-" + label, "signing_input",
                  {**fields, "terms_digest": None if value is None else b64(value)})


def answer_cases(keys):
    first = document(grant(), one(grant()))
    base = with_terms(first)

    def make(case_id, *, doc=base, action="approve", key_name="passkey", counter=7, flags=5,
             rp=RP, origin=ORIGIN, surface="verify_answer"):
        inputs = {**challenge_inputs(doc), "action": action}
        token = b64(challenge(inputs))
        credential = dict(credential_id=b64(CREDENTIAL_ID), person=WHO, public_key=keys.public(key_name),
                          valid_from=100, valid_before=200)
        expected = dict(context=doc["context"], person=WHO, rp_id=RP, origin=ORIGIN, time=100,
                        separation="required", credential=credential,
                        **{key: value for key, value in inputs.items() if key != "digest"})
        facts = dict(digest=inputs["digest"], action=action, sign_count=counter,
                     backup_eligible=bool(flags & 8), backed_up=bool(flags & 16))
        if "terms_digest" in doc:
            expected["terms_digest"] = facts["terms_digest"] = doc["terms_digest"]
        auth_data = digest(rp.encode()) + bytes([flags]) + counter.to_bytes(4, "big")
        client_data = canonical(dict(type="webauthn.get", challenge=token, origin=origin))
        signature = keys.sign(key_name, auth_data + digest(client_data))
        answer = dict(v=1, profile=ANSWER, nonce=b64(NONCE), credential_id=b64(CREDENTIAL_ID),
                      authenticator_data=b64(auth_data), client_data_json=b64(client_data),
                      signature=b64(signature))
        return row(case_id, surface, dict(document=b64(canonical(doc)), answer=b64(canonical(answer)),
                                          answer_expected=expected), facts=facts, challenge=token)

    approved = make("es256-approve")
    yield approved
    yield make("es256-refuse", action="refuse", flags=0x1D, counter=0xFFFFFFFF)
    yield make("rs256-approve", key_name="rsa-2048-65537")
    yield make("rs256-refuse", key_name="rsa-2048-65537", action="refuse")
    for major in (2, 3):
        payload = grant(major, ["example"])
        yield make(f"es256-approve-v{major}", doc=with_terms(document(payload, one(payload))))
    yield make("es256-approve-standing", doc=with_terms(document(grant())))

    def expecting(label, /, **fields):
        return refused(approved, label, answer_expected={**approved["answer_expected"], **fields})

    for label, fields in [
        ("case", dict(case_id="case-2")), ("revision", dict(revision=2)), ("slot", dict(slot="slot-2")),
        ("role", dict(role="other")), ("action", dict(action="refuse")), ("person", dict(person="other")),
        ("nonce", dict(nonce=b64(DIGEST))), ("rp-id", dict(rp_id="other.test")),
        ("origin", dict(origin="https://other.test")), ("time-expired", dict(time=200)),
    ]:
        yield expecting("changed-" + label, **fields)
    for field in CONTEXT:
        yield expecting("changed-context-" + field, context={**CONTEXT, field: "other"})
    credential = approved["answer_expected"]["credential"]
    for label, fields in [
        ("wrong-key", dict(public_key=keys.public("other-passkey"))), ("retired", dict(valid_before=100)),
        ("not-yet-valid", dict(valid_from=101)),
    ]:
        yield expecting("credential-" + label, credential={**credential, **fields})
    yield refused(approved, "credential-missing", answer_expected={
        key: value for key, value in approved["answer_expected"].items() if key != "credential"})
    yield refused(make("signed-other-rp", rp="other.test"), "signed-other-rp")
    yield refused(make("signed-other-origin", origin="https://other.test"), "signed-other-origin")

    # These documents keep the original signed answer.
    for label, trail, value in [
        ("requester", ("requester",), "other"), ("initiator", ("initiator",), "other"),
        ("grant", ("grant", "jti"), "other"),
        ("effect-entry", ("effects", 0), dict(operation="read", kind="statement", digest=b64(DIGEST))),
    ]:
        yield refused(approved, "changed-" + label, document=b64(canonical(change(base, trail, value))))
    stated = make("statement-entry", doc=with_terms(
        {**first, "effects": [dict(operation="read", kind="statement", digest=b64(DIGEST))]}))
    yield stated
    yield refused(stated, "changed-declared-absence", document=b64(canonical({**base, "effects": [absent()]})))
    # The host's expected digest matches the changed document, so only the signature can refuse.
    yield refused(approved, "changed-terms", document=b64(canonical(with_terms(first, OTHER_TERMS))),
                  answer_expected={**approved["answer_expected"], "terms_digest": b64(OTHER_TERMS)})
    for label, value in [("other", OTHER_TERMS), ("empty", b""), ("zero", bytes(32)),
                         ("short", TERMS[:31]), ("long", TERMS + b"\0")]:
        yield expecting("expected-terms-" + label, terms_digest=b64(value))
    yield refused(approved, "expected-terms-missing", answer_expected={
        key: value for key, value in approved["answer_expected"].items() if key != "terms_digest"})

    earlier = make("revision-1-accepts-its-answer", doc=first, surface="revision_1_answer")
    yield earlier
    yield refused(approved, "revision-1-answer", answer=earlier["answer"])
    yield refused(approved, "revision-1-document-and-answer", document=earlier["document"],
                  answer=earlier["answer"])
    yield refused(approved, "revision-1-refuses-answer", surface="revision_1_answer")


def effect_cases(keys):
    # A statement signature does not cover the document, so each revision 1 case keeps its signed
    # bytes while the document and its expected digest move to revision 2.
    digests = {}
    for source in fixtures.effect_cases(keys):
        earlier = json.loads(unb64(source["document"]))
        doc = with_terms(earlier)
        moved = b64(document_digest(canonical(doc)))
        digests[b64(document_digest(canonical(earlier)))] = moved
        expected = source["statement_expected"]
        known = expected["document_digest"]
        case = {**source, "id": "statement-" + source["id"], "document": b64(canonical(doc)),
                "statement_expected": {**expected, "document_digest": digests.get(known, known)}}
        if source["expected"]["verdict"] == "invalid":
            yield case
            continue
        case["expected"] = {**source["expected"], "document_digest": moved}
        yield case
        changed = with_terms(earlier, OTHER_TERMS)
        yield refused(case, case["id"] + "-changed-terms", document=b64(canonical(changed)))
        yield refused({**source, "surface": "verify_effect"}, case["id"] + "-revision-1-document")
        yield {**source, "id": case["id"] + "-revision-1-accepts", "surface": "revision_1_effect"}
        yield refused(case, case["id"] + "-revision-1-refuses", surface="revision_1_effect")


def write(cases, check):
    if len({case["id"] for case in cases}) != len(cases):
        raise ValueError("Case identifiers are not unique")
    CORPUS.mkdir(parents=True, exist_ok=True)
    data = canonical(cases) + b"\n"
    index = dict(format="bap-approval-document/2", case_count=len(cases),
                 counts={verdict: sum(case["expected"]["verdict"] == verdict for case in cases)
                         for verdict in ("valid", "invalid")},
                 files=[dict(path="cases.json", sha256=sha256(data).hexdigest(), bytes=len(data))],
                 sources={source: sha256((ROOT / source).read_bytes()).hexdigest()
                          for source in (fixtures.SOURCE, SOURCE, SIGNATURES)})
    for filename, value in (("cases.json", data), ("index.json", canonical(index) + b"\n")):
        target = CORPUS / filename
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
    keys = fixtures.FixtureKeys(args.refresh_signatures)
    cases = [*document_cases(), *revision_1_document_cases(), *signing_cases(), *answer_cases(keys),
             *effect_cases(keys)]
    keys.finish()
    write(cases, args.check)
    print(f"approval-document-v2 {len(cases)}")


if __name__ == "__main__":
    main()
