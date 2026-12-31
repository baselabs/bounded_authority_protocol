import hashlib
import json

from bounded_authority_verifier import delegation as d
from bounded_authority_verifier import v2
from bounded_authority_verifier.base64url import base64url_decode
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.v1 import HistoricalPublicKey
from corpus_support import ROOT as CORPUS_ROOT
from corpus_support import TEST_SUPPORT_ROOT

ROOT = CORPUS_ROOT / "application-profiles/delegated-grant"


def test_independent_delegation_corpus():
    assert (
        hashlib.sha256((ROOT / "index.json").read_bytes()).hexdigest()
        == "6c2d53a00840f362aea7b574ddeb3030b0c52aa8d3b735b7c5e4eb1a719dd7cf"
    )
    p = json.loads((ROOT / "profile.json").read_bytes())
    keys = (
        HistoricalPublicKey(
            "root", _unwrap(base64url_decode(p["root_public_key"].encode())), 0, None
        ),
    )
    for c in json.loads((ROOT / "decode.json").read_bytes()):
        assert d.decode_grant(c["compact"].encode()).is_ok == c["decode"], c["id"]
    for c in json.loads((ROOT / "cases.json").read_bytes()):
        expected = d.Expected(
            root_keys=keys, bounds=None, **{**p["expected"], **c["expected_overrides"]}
        )
        chain = d.Chain(
            tuple(x.encode() for x in c["grants"]),
            c["withdrawal_assertion"].encode(),
            _unwrap(base64url_decode(c["withdrawal_content"].encode())),
        )
        assert d.check_chain(chain, expected).is_ok == c["verify"], c["id"]
        if c["verify"]:
            leaf = d.ExpectedLeaf(
                "POST",
                "https://endpoint.example/accept",
                "123e4567-e89b-42d3-a456-426614174000",
                "accept",
                v2.JObject({"amount": v2.JInt(10)}),
                60,
                v2.NonceNotRequired(),
            )
            result = d.check_envelope(chain, c["proof"].encode(), expected, leaf)
            assert result.is_ok, c["id"]
            path = result.value.chain.offline_path
            if c["id"] in ("offline-depth-one", "depth-two"):
                assert path is not None and len(path) == len(chain.grants)
                assert [(e.digest, e.count, e.value) for e in path] == [
                    (hashlib.sha256(g).digest(), 3, 5000) for g in chain.grants
                ]
            if c["id"] == "online-depth-one":
                assert path is None


def test_budget_links():
    from bounded_authority_verifier import budget_assertion as b

    p = json.loads((ROOT / "profile.json").read_bytes())
    keys = (
        HistoricalPublicKey(
            "root", _unwrap(base64url_decode(p["root_public_key"].encode())), 0, None
        ),
    )
    for c in json.loads((ROOT / "budget-links.json").read_bytes()):
        expected = b.ExpectedLink(
            keys, "issuer", "A", 3, c["expected_overrides"].get("child_min_seq", 3), 200, None
        )
        link = b.Link(
            *(
                c[k].encode()
                for k in ("parent_assertion", "parent_grant", "child_assertion", "child_grant")
            )
        )
        assert b.verify_link(link, expected).is_ok == c["verify"], c["id"]


def test_producer_matches_independent_bytes():
    from bounded_authority_verifier.base64url import base64url_encode
    from bounded_authority_verifier.json_alg import JInt

    c = json.loads((ROOT / "cases.json").read_bytes())[0]
    wire = c["grants"][-1].encode()
    result = d.decode_grant(wire)
    assert result.is_ok
    g = result.value.grant
    # Operation inputs use the SDK's existing closed selector mappings.
    producer = v2.GrantProducer(
        g.key_id,
        g.issuer,
        g.grant_id,
        g.audiences,
        g.issued_at,
        g.not_before,
        g.expires_at,
        _unwrap(base64url_encode(g.holder_thumbprint)).decode(),
        [
            v2.OperationInput(
                "accept", ["all", {"kind": "gte", "path": ["amount"], "value": JInt(0)}]
            )
        ],
    )
    link = d.Grant(
        c["grants"][0].encode(), result.value.signer_public_key, producer, result.value.depth
    )
    input = d.grant_signing_input(link)
    assert input.is_ok
    h, p, s = wire.split(b".")
    assert input.value.protected_segment == h and input.value.payload_segment == p
    assembled = d.assemble_compact(input.value, _unwrap(base64url_decode(s)))
    assert assembled.is_ok and assembled.value == wire
    assert not d.assemble_compact(input.value, bytes(64)).is_ok


def test_selector_numeric_tags():
    rows = json.loads((TEST_SUPPORT_ROOT / "delegation_guard_cases.json").read_bytes())
    for c in rows:
        keys = (
            HistoricalPublicKey(
                "root", _unwrap(base64url_decode(c["root_public_key"].encode())), 0, None
            ),
        )
        expected = d.Expected(keys, "issuer", "A", 2, 120, 200, 0, None)
        chain = d.Chain(
            tuple(x.encode() for x in c["grants"]),
            c["withdrawal_assertion"].encode(),
            _unwrap(base64url_decode(c["withdrawal_content"].encode())),
        )
        assert d.check_chain(chain, expected).is_ok == c["verify"], c["id"]
