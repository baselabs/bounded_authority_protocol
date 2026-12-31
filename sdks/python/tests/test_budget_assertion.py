"""The root budget assertion profile consumes the independent signed corpus."""

from bounded_authority_verifier import budget_assertion
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT
from corpus_support import TEST_SUPPORT_ROOT


def test_parent_spent_cannot_be_restored_by_a_child():
    import json

    from bounded_authority_verifier.base64url import base64url_decode
    from bounded_authority_verifier.v1 import HistoricalPublicKey

    corpus = json.loads((TEST_SUPPORT_ROOT / "budget_link_edges.json").read_bytes())
    roots = (
        HistoricalPublicKey(
            "root", _unwrap(base64url_decode(corpus["root_public_key"].encode())), 0, None
        ),
    )
    expected = budget_assertion.ExpectedLink(roots, "issuer", "A", 3, 3, 200, None)
    for row in corpus["cases"]:
        link = budget_assertion.Link(
            *(
                row[name].encode()
                for name in ("parent_assertion", "parent_grant", "child_assertion", "child_grant")
            )
        )
        assert budget_assertion.verify_link(link, expected).is_ok == row["verify"], row["id"]


def test_surface_exists():
    assert not budget_assertion.decode(b"bad").is_ok


def test_independent_corpus():
    import hashlib
    import json

    from bounded_authority_verifier import budget_window, v1, v2, v3
    from bounded_authority_verifier.base64url import base64url_decode

    folder = CORPUS_ROOT / "attestation-profiles/budget-assertion"
    assert (
        hashlib.sha256((folder / "index.json").read_bytes()).hexdigest()
        == "e8d1e8edacfee2ec98b21d842a41392ffa32dee7fa81eac29f45a92c35bd6640"
    )
    profile = json.loads((folder / "profile.json").read_bytes())
    for row in json.loads((folder / "cases.json").read_bytes()):
        roots = tuple(
            v1.HistoricalPublicKey(
                k["key_id"],
                _unwrap(base64url_decode(k["public_key"].encode())),
                k["valid_from"],
                None if k["valid_before"] == "unbounded" else k["valid_before"],
            )
            for k in row["root_keys"]
        )
        e = budget_assertion.Expected(
            root_keys=roots, bounds=None, **{**profile["expected"], **row["expected_overrides"]}
        )
        wire = row["compact"].encode()
        assert not budget_window.decode_budget_window(wire).is_ok
        for module in (v1, v2, v3):
            assert not module.decode_grant(wire).is_ok
        d = budget_assertion.decode(wire)
        assert d.is_ok == row["decode"], row["id"]
        result = budget_assertion.verify(wire, row["grant"].encode(), e)
        assert result.is_ok == row["verify"], row["id"]
        if result.is_ok:
            available = d.value.cap - d.value.spent
            assert budget_assertion.headroom(wire, result.value, available).value == 0
            assert not budget_assertion.headroom(wire, result.value, available + 1).is_ok
            assert not budget_assertion.headroom(wire, result.value, 1.0).is_ok
            assert not {"cap", "spent", "currency"} & vars(result.value).keys()
        if row["id"] == "valid":
            a = budget_assertion.Assertion(
                **{k: v for k, v in vars(d.value).items() if k != "verification"}
            )
            from bounded_authority_verifier.bounds import Bounds

            for name in (
                "compact_bytes",
                "anchor_bytes",
                "json_bytes",
                "decoded_segment_bytes",
                "encoded_segment_bytes",
            ):
                assert not budget_assertion.signing_input(a, Bounds({name: 1})).is_ok, name
            produced = budget_assertion.signing_input(a).value
            h, p, s = wire.split(b".")
            assert produced.protected_segment == h and produced.payload_segment == p
            assert (
                budget_assertion.assemble_compact(produced, _unwrap(base64url_decode(s))).value
                == wire
            )
