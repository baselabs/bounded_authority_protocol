import hashlib
import json

from bounded_authority_verifier import consumption_record as cr
from bounded_authority_verifier import v2
from bounded_authority_verifier.base64url import base64url_decode
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT

ROOT = CORPUS_ROOT / "application-profiles/consumption-record"


def test_independent_corpus():
    assert (
        hashlib.sha256((ROOT / "index.json").read_bytes()).hexdigest()
        == "cbf55444d0ece83365a2f4547c25a81d5d29d00005ac8c74ded23edaf7b54e34"
    )
    p = json.loads((ROOT / "profile.json").read_bytes())
    for c in json.loads((ROOT / "cases.json").read_bytes()):
        record = cr.ConsumptionRecord(**c["record"])
        expected = cr.Expected(
            record,
            v2.TrustedIssuer("root", _unwrap(base64url_decode(p["public_key"].encode()))),
            "issuer",
            "A",
            v2.JObject({}),
            150,
            0,
            60,
            v2.NonceNotRequired(),
        )
        assert cr.decode(c["artifact"].encode()).is_ok == c["decode"], c["id"]
        assert (
            cr.check(
                c["grant"].encode(), c["proof"].encode(), c["artifact"].encode(), expected
            ).is_ok
            == c["check"]
        ), c["id"]
