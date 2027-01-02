import json
from collections import Counter

from bounded_authority_verifier import (
    action_approval,
    budget_assertion,
    budget_window,
    content_assertion,
    content_assertion_es256,
    delegation,
    detached_artifact,
    offline_grant,
    permission_answer,
    role_attestation,
    session_bounds,
    signed_response,
    v1,
    v2,
    v3,
)
from bounded_authority_verifier import (
    role_attestation_es256 as es256,
)
from bounded_authority_verifier.approval_record import RecordBounds
from bounded_authority_verifier.base64url import base64url_decode, base64url_encode
from bounded_authority_verifier.bounds import Bounds
from bounded_authority_verifier.error import Err, InvalidError, Ok, _unwrap
from corpus_support import ROOT, integrity

_CERTIFIED_INDEX_SHA256 = "b958b362149668869c8431cadde11cb8d64a3385bf316bdfb00b34c38c99cb2b"
_PROFILE = "bap-role-attestation-es256/1"
_COUNTS = {"attestation": 182, "assembly": 46, "separation": 28}
_UNIMPLEMENTED = {"holder-custody": "holder-custody attestation"}


def _raw(value):
    return _unwrap(base64url_decode(value.encode()))


def _encoded(value):
    return _unwrap(base64url_encode(value)).decode()


def _reject(result):
    assert isinstance(result, Err)
    assert type(result.error) is InvalidError
    assert result.error.args == ("invalid",)


def _outcome(result, project):
    if isinstance(result, Ok):
        return project(result.value)
    _reject(result)
    return "invalid"


def _project(value, fields):
    return {
        name: _encoded(item) if isinstance(item, bytes) else item
        for name in fields.split()
        for item in (getattr(value, name),)
    }


def _context(profile, override, bounds):
    assert override.keys() <= {
        "attestor_key_id",
        "attestor_sec1",
        "attestor_valid_from",
        "attestor_valid_before",
        "subject_key_id",
        "subject_sec1",
        "now",
    }
    attestor, subject = profile["attestor"], profile["subject"]
    end = override.get("attestor_valid_before", attestor["valid_before"])
    return es256.ExpectedAttestation(
        es256.TrustedAttestor(
            override.get("attestor_key_id", attestor["key_id"]),
            _raw(override.get("attestor_sec1", attestor["public_key"])),
            override.get("attestor_valid_from", attestor["valid_from"]),
            None if end == "unbounded" else end,
        ),
        override.get("subject_key_id", subject["key_id"]),
        _raw(override.get("subject_sec1", subject["public_key"])),
        override.get("now", profile["now"]),
        bounds,
    )


def _attestation(case, profile, bounds):
    compact = case["compact"].encode()
    decoded = es256.decode_attestation(compact, bounds)
    facts = es256.verify_attestation(
        compact, _context(profile, case.get("expected_overrides", {}), bounds)
    )
    if isinstance(decoded, Ok):
        assert repr(decoded.value) == (
            "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>"
        )
    if isinstance(facts, Ok):
        assert repr(facts.value) == (
            "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>"
        )
    return {
        "decode": _outcome(
            decoded,
            lambda value: _project(
                value,
                "version attestor_key_id jti key_id public_key role nbf exp verification",
            ),
        ),
        "verify": _outcome(
            facts,
            lambda value: _project(
                value,
                "version attestor_key_id attestor_key_fingerprint subject_key_id "
                "subject_key_fingerprint role jti nbf exp verification trust",
            ),
        ),
    }


def _assembly(case, bounds):
    wire = case["signing_input"]
    signing = es256.SigningInput(
        wire["kind"],
        wire["protected_segment"].encode(),
        wire["payload_segment"].encode(),
        wire["message"].encode(),
    )
    if "producer" in case:
        producer = dict(case["producer"])
        producer["public_key"] = _raw(producer["public_key"])
        assert es256.attestation_signing_input(es256.AttestationProducer(**producer), bounds) == Ok(
            signing
        )
    return _outcome(es256.assemble_compact(signing, _raw(case["signature"]), bounds), bytes.decode)


_DECODERS = {
    "v1-grant": v1.decode_grant,
    "v1-proof": v1.decode_proof,
    "v2-grant": v2.decode_grant,
    "v2-proof": v2.decode_proof,
    "v3-grant": v3.decode_grant,
    "v3-proof": v3.decode_proof,
    "loopback": v1.decode_local_loopback_http_proof,
    "detached-artifact": detached_artifact.decode_proof,
    "permission-answer": permission_answer.decode_proof,
    "offline-grant": offline_grant.decode_grant,
    "delegated-grant": delegation.decode_grant,
    "role-attestation": role_attestation.decode_attestation,
    "ca1": content_assertion.decode_assertion,
    "signed-response": signed_response.decode_response,
    "budget-window": budget_window.decode_budget_window,
    "ca-es256": content_assertion_es256.decode_assertion,
    "budget-assertion": budget_assertion.decode,
    "session-bounds": session_bounds.decode_bounds_statement,
    "enforcement-acknowledgment": session_bounds.decode_enforcement_acknowledgment,
}


def _archive_verifier(case_id, foreign):
    major, surface = case_id.split("-", 1)
    api = {"v1": v1, "v2": v2, "v3": v3}[major]
    directory = {"anchor": "boundary-anchor", "transition": "key-transition"}[surface]
    doc = json.loads((ROOT / major / "corpus/cases" / directory / "verify.json").read_bytes())
    fixture = next(item["input"] for item in doc["cases"] if item["input"]["compact"] == foreign)

    def key(name):
        fields = dict(fixture[name])
        fields["public_key"] = _raw(fields["public_key"])
        return api.HistoricalPublicKey(**fields)

    expected = {
        name: _raw(value) if name == "chain_hash" or name.endswith("_fingerprint") else value
        for name, value in fixture["expected"].items()
    }
    expected["bounds"] = Bounds(expected.get("bounds"))
    if surface == "anchor":
        return lambda compact: api.verify_historical_anchor(
            compact, key("key"), api.ExpectedAnchor(**expected)
        )
    return lambda compact: api.verify_key_transition(
        compact,
        key("current_key"),
        key("next_key"),
        api.ExpectedKeyTransition(**expected),
    )


def _approval_verifier(case):
    source = case["context"]
    context = {name: value for name, value in source.items() if name != "snapshot"}
    snapshot = source["snapshot"]
    entries = []
    for entry in snapshot["entries"]:
        key = dict(entry["key"])
        key["public_key"] = _raw(key["public_key"])
        entries.append(
            action_approval.TrustEntry(
                entry["issuer"],
                v1.HistoricalPublicKey(**key),
                tuple(entry["roles"]),
            )
        )
    context["snapshot"] = action_approval.TrustSnapshot(
        suite=action_approval.Suite(snapshot["suite"]),
        trust_domain=snapshot["trust_domain"],
        provenance=snapshot["provenance"],
        as_of=snapshot["as_of"],
        entries=tuple(entries),
    )
    context["revision_digest"] = _raw(context["revision_digest"])
    context["roles"], context["resources"] = tuple(context["roles"]), tuple(context["resources"])
    context["bounds"] = Bounds(context["bounds"])
    context["record_bounds"] = RecordBounds(**context["record_bounds"])
    verify = {
        "action-approval-eddsa": action_approval.verify_approval_eddsa,
        "action-approval-es256": action_approval.verify_approval_es256,
    }[case["id"]]
    return lambda compact: verify(
        _raw(case["record"]), compact, action_approval.ApprovalContext(**context)
    )


def _separation(case, profile, bounds):
    case_id = case["id"]
    foreign, candidate = case["foreign"].encode(), case["candidate"].encode()
    expected = _context(profile, {}, bounds)
    _reject(es256.decode_attestation(foreign, bounds))
    _reject(es256.verify_attestation(foreign, expected))
    assert isinstance(es256.decode_attestation(candidate, bounds), Ok)
    assert isinstance(es256.verify_attestation(candidate, expected), Ok)
    if case_id in _UNIMPLEMENTED:
        return _UNIMPLEMENTED[case_id]
    if case_id in _DECODERS:
        decode = _DECODERS[case_id]
        assert isinstance(decode(foreign, bounds), Ok)
        _reject(decode(candidate, bounds))
    elif case_id.endswith(("-anchor", "-transition")):
        verify = _archive_verifier(case_id, case["foreign"])
        assert isinstance(verify(foreign), Ok)
        _reject(verify(candidate))
    elif case_id in ("action-approval-eddsa", "action-approval-es256"):
        verify = _approval_verifier(case)
        assert isinstance(verify(foreign), action_approval.VerifiedApprovalFacts)
        assert isinstance(verify(candidate), action_approval.Diagnostic)
    else:
        raise AssertionError(f"unknown separation surface {case_id}")
    if case_id == "role-attestation":
        source = ROOT / "attestation-profiles/role-attestation/v1/profile.json"
        ed = json.loads(source.read_bytes())
        attestor, subject = ed["attestor"], ed["subject"]
        verify_context = role_attestation.ExpectedAttestation(
            role_attestation.TrustedAttestor(
                attestor["key_id"],
                _raw(attestor["public_key"]),
                attestor["valid_from"],
                attestor["valid_before"],
            ),
            subject["key_id"],
            _raw(subject["public_key"]),
            ed["now"],
            bounds,
        )
        assert isinstance(role_attestation.verify_attestation(foreign, verify_context), Ok)
        _reject(role_attestation.verify_attestation(candidate, verify_context))
    return None


def test_role_attestation_es256_corpus():
    root = ROOT / "attestation-profiles/role-attestation-es256/v1"
    index, cases = integrity(root, _CERTIFIED_INDEX_SHA256)
    profile = json.loads((root / "profile.json").read_bytes())
    assert index["profile"] == profile["profile"] == _PROFILE
    assert index["revision"] == profile["revision"] == 1
    counts, unimplemented = Counter(), set()
    for _, case in cases:
        kind = case["kind"]
        counts[kind] += 1
        bounds = Bounds(case.get("bounds"))
        if kind == "attestation":
            actual = _attestation(case, profile, bounds)
        elif kind == "assembly":
            actual = _assembly(case, bounds)
        elif kind == "separation":
            missing = _separation(case, profile, bounds)
            if missing is not None:
                unimplemented.add(missing)
                continue
            actual = "both_reject"
        else:
            raise AssertionError(f"unknown case kind {kind}")
        assert actual == case["expected"], case["id"]
    assert counts == profile["case_counts"] == _COUNTS
    assert unimplemented == set(_UNIMPLEMENTED.values())
    print(
        f"{_PROFILE}: {sum(counts.values())} cases. One-way separation: {', '.join(sorted(unimplemented))}"
    )
