# SPDX-License-Identifier: Apache-2.0

"""Replay the independently generated approval and effect corpus through the public SDK."""

import base64
import hashlib
import json
from dataclasses import replace

import pytest

from bounded_authority_verifier import approval_document as approval
from bounded_authority_verifier import approval_document_v2 as terms_approval
from bounded_authority_verifier import effect_statement as effect
from bounded_authority_verifier import v1, v2, v3
from bounded_authority_verifier.bounds import Bounds
from bounded_authority_verifier.error import Err, Ok
from bounded_authority_verifier.json_alg import json_decode
from bounded_authority_verifier.v1 import HistoricalPublicKey
from corpus_support import ROOT

CORPUS = ROOT / "application-profiles"


def raw(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def cases(profile):
    path = CORPUS / profile
    index = json.loads((path / "index.json").read_bytes())
    data = (path / "cases.json").read_bytes()
    assert index["files"] == [
        {"path": "cases.json", "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    ]
    rows = json.loads(data)
    assert index["case_count"] == len(rows) == len({row["id"] for row in rows})
    return [pytest.param(row, id=row["id"]) for row in rows]


def challenge(value):
    return approval.Challenge(
        document_digest=raw(value["digest"]),
        case_id=value["case_id"],
        revision=value["revision"],
        slot=value["slot"],
        role=value["role"],
        action=value["action"],
        nonce=raw(value["nonce"]),
    )


def credential(value):
    if value is None:
        return None
    key = value["public_key"]
    public = (
        approval.ES256Key(raw(key["point"]))
        if key["algorithm"] == "es256"
        else approval.RS256Key(raw(key["modulus"]), key["exponent"])
    )
    return approval.Credential(
        raw(value["credential_id"]),
        value["person"],
        public,
        value["valid_from"],
        value["valid_before"],
    )


def expected_answer(values, limits):
    return {
        "context": approval.Context(**values["context"]),
        "case_id": values["case_id"],
        "revision": values["revision"],
        "slot": values["slot"],
        "role": values["role"],
        "action": values["action"],
        "person": values["person"],
        "nonce": raw(values["nonce"]),
        "rp_id": values["rp_id"],
        "origin": values["origin"],
        "time": values["time"],
        "separation": values["separation"],
        "credential": credential(values.get("credential")),
        "bounds": limits,
    }


def expected_statement(values):
    attestor = values["attestor"]
    return effect.Expected(
        document_digest=raw(values["document_digest"]),
        attestor=HistoricalPublicKey(
            attestor["key_id"],
            raw(attestor["public_key"]),
            attestor["valid_from"],
            attestor["valid_before"],
        ),
        issuer=values["issuer"],
        audience=values["audience"],
        purpose=values["purpose"],
        time=values["time"],
    )


@pytest.mark.parametrize("row", cases("approval-document"))
def test_approval_document(row):
    expected = row["expected"]
    limits = Bounds(row.get("limits"))
    match row["surface"]:
        case "document":
            document = raw(row["document"])
            decoded = approval.decode(document, limits)
            if expected["verdict"] == "invalid":
                assert isinstance(decoded, Err)
                assert isinstance(approval.digest(document, limits), Err)
                return
            assert isinstance(decoded, Ok)
            assert decoded.value.grant == raw(expected["grant_payload"])
            assert approval.encode(decoded.value, limits) == Ok(document)
            assert approval.digest(document, limits) == Ok(raw(expected["digest"]))
            terms = approval.decode_grant(document, limits).value
            assert terms.grant_id == "grant-1"
            if row["id"].startswith("standing-v") and row["id"].endswith("-aud-array"):
                major = {1: v1, 2: v2, 3: v3}[terms.version]
                grant = major.GrantProducer(
                    key_id=row["key_id"],
                    issuer=terms.issuer,
                    grant_id=terms.grant_id,
                    audiences=terms.audiences,
                    issued_at=terms.issued_at,
                    not_before=terms.not_before,
                    expires_at=terms.expires_at,
                    holder_thumbprint=base64.urlsafe_b64encode(terms.holder_thumbprint)
                    .decode()
                    .rstrip("="),
                    operations=[major.OperationInput("read", ["all"])],
                )
                assert approval.grant_payload(grant, limits) == Ok(raw(expected["grant_payload"]))
            signing = approval.grant_signing_input(document, row["key_id"], limits).value
            actual = signing.protected_segment + b"." + signing.payload_segment
            assert actual == expected["signing_input"].encode()
            if "invocation" in expected:
                args = json_decode(json.dumps(row["arguments"]).encode(), limits).value
                assert approval.invocation_digest(decoded.value.grant, "read", args, limits) == Ok(
                    raw(expected["invocation"])
                )
        case "invocation":
            args = json_decode(json.dumps(row["arguments"]).encode(), limits).value
            result = approval.invocation_digest(
                raw(row["grant_payload"]), row["operation"], args, limits
            )
            if expected["verdict"] == "valid":
                assert result == Ok(raw(expected["invocation"]))
            else:
                assert isinstance(result, Err)
        case "challenge":
            context = row["inputs"]
            if "extra" in context:
                assert isinstance(approval.challenge(context, limits), Err)
                return
            result = approval.challenge(challenge(context), limits)
            if expected["verdict"] == "valid":
                assert result == Ok(raw(expected["challenge"]))
            else:
                assert isinstance(result, Err)
        case "verify_answer":
            values = row["answer_expected"]
            fields = approval.ExpectedAnswer(**expected_answer(values, limits))
            answer = raw(row["answer"])
            result = approval.verify_answer(raw(row["document"]), answer, fields)
            if expected["verdict"] == "invalid":
                assert isinstance(result, Err)
                return
            facts = result.value
            for field in ("action", "sign_count", "backup_eligible", "backed_up"):
                assert getattr(facts, field) == expected["facts"][field]
            assert facts.document_digest == raw(expected["facts"]["digest"])
            assert facts.trust == "not_evaluated"
            assert approval.encode_answer(
                approval.decode_answer(answer, limits).value, limits
            ) == Ok(answer)
        case _:
            pytest.fail(f"Unknown corpus surface {row['surface']!r}")


@pytest.mark.parametrize("row", cases("effect-statement"))
def test_effect_statement(row):
    values = row["statement_expected"]
    document, content = raw(row["document"]), raw(row["content"])
    expected = expected_statement(values)
    result = effect.verify(document, row["assertion"].encode(), content, expected)
    output = row["expected"]
    if output["verdict"] == "invalid":
        assert isinstance(result, Err)
        return
    assert result.value.assertion_digest == raw(output["assertion_digest"])
    assert result.value.document_digest == raw(output["document_digest"])
    assert result.value.attestor_key_id == output["key_id"]
    assert result.value.trust == "not_evaluated"
    assert effect.profile_digest() == raw(output["profile_digest"])
    assert effect.encode(effect.decode(content).value) == Ok(content)
    payload = approval.decode(document).value.grant
    assert effect.grant_digest(payload) == Ok(raw(output["grant_digest"]))


def document_results(functions, document, key_id, limits, *terms):
    """Collect every function that reads a whole document, in one revision."""
    return [
        functions.decode(document, limits),
        functions.decode_grant(document, limits),
        functions.digest(document, limits),
        functions.grant_signing_input(document, *terms, key_id, limits),
    ]


@pytest.mark.parametrize("row", cases("approval-document-v2"))
def test_approval_document_terms(row):
    expected = row["expected"]
    valid = expected["verdict"] == "valid"
    outcome = Ok if valid else Err
    limits = Bounds(row.get("limits"))
    document = raw(row["document"])
    match row["surface"]:
        case "document":
            host = raw(row["terms_digest"])
            results = document_results(terms_approval, document, "issuer-1", limits, host)
            assert all(isinstance(result, outcome) for result in results)
            if not valid:
                return
            decoded, grant, digest, signing = (result.value for result in results)
            assert decoded.grant == raw(expected["grant_payload"])
            assert decoded.terms_digest == raw(expected["terms_digest"])
            assert grant.grant_id == "grant-1"
            assert digest == raw(expected["digest"])
            actual = signing.protected_segment + b"." + signing.payload_segment
            assert actual == expected["signing_input"].encode()
            assert terms_approval.encode(decoded, limits) == Ok(document)
            for refused in (None, bytes(32), host[:31], host + b"\0"):
                changed = replace(decoded, terms_digest=refused)
                assert isinstance(terms_approval.encode(changed, limits), Err)
            assert isinstance(approval.encode(decoded, limits), Err)
            assert approval.challenge(challenge(row["inputs"]), limits) == Ok(
                raw(expected["challenge"])
            )
            if "invocation" in expected:
                args = json_decode(json.dumps(row["arguments"]).encode(), limits).value
                assert approval.invocation_digest(decoded.grant, "read", args, limits) == Ok(
                    raw(expected["invocation"])
                )
        case "signing_input":
            assert isinstance(terms_approval.decode(document, limits), Ok)
            host = None if row["terms_digest"] is None else raw(row["terms_digest"])
            result = terms_approval.grant_signing_input(document, host, row["key_id"], limits)
            assert isinstance(result, outcome)
            if valid:
                actual = result.value.protected_segment + b"." + result.value.payload_segment
                assert actual == expected["signing_input"].encode()
        case "verify_answer":
            values = row["answer_expected"]
            host = raw(values["terms_digest"]) if "terms_digest" in values else None
            fields = terms_approval.ExpectedAnswer(
                **expected_answer(values, limits), terms_digest=host
            )
            result = terms_approval.verify_answer(document, raw(row["answer"]), fields)
            assert isinstance(result, outcome)
            if valid:
                facts = result.value
                for field in ("action", "sign_count", "backup_eligible", "backed_up"):
                    assert getattr(facts, field) == expected["facts"][field]
                assert facts.version == 2
                assert facts.trust == "not_evaluated"
                assert facts.document_digest == raw(expected["facts"]["digest"])
                assert facts.terms_digest == raw(expected["facts"]["terms_digest"])
        case "verify_effect":
            result = terms_approval.verify_effect_statement(
                document,
                row["assertion"].encode(),
                raw(row["content"]),
                expected_statement(row["statement_expected"]),
            )
            assert isinstance(result, outcome)
            if valid:
                assert result.value.assertion_digest == raw(expected["assertion_digest"])
                assert result.value.document_digest == raw(expected["document_digest"])
                assert result.value.attestor_key_id == expected["key_id"]
        case "revision_1_document":
            results = document_results(approval, document, row["key_id"], limits)
            assert all(isinstance(result, outcome) for result in results)
        case "revision_1_answer":
            fields = approval.ExpectedAnswer(**expected_answer(row["answer_expected"], limits))
            result = approval.verify_answer(document, raw(row["answer"]), fields)
            assert isinstance(result, outcome)
        case "revision_1_effect":
            result = effect.verify(
                document,
                row["assertion"].encode(),
                raw(row["content"]),
                expected_statement(row["statement_expected"]),
            )
            assert isinstance(result, outcome)
        case _:
            pytest.fail(f"Unknown corpus surface {row['surface']!r}")
