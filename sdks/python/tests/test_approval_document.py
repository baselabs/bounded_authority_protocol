# SPDX-License-Identifier: Apache-2.0

"""Replay the independently generated approval and effect corpus through the public SDK."""

import base64
import hashlib
import json

import pytest

from bounded_authority_verifier import approval_document as approval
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
            fields = approval.ExpectedAnswer(
                context=approval.Context(**values["context"]),
                case_id=values["case_id"],
                revision=values["revision"],
                slot=values["slot"],
                role=values["role"],
                action=values["action"],
                person=values["person"],
                nonce=raw(values["nonce"]),
                rp_id=values["rp_id"],
                origin=values["origin"],
                time=values["time"],
                separation=values["separation"],
                credential=credential(values.get("credential")),
                bounds=limits,
            )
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
    attestor = values["attestor"]
    document, content = raw(row["document"]), raw(row["content"])
    expected = effect.Expected(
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
