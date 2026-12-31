"""Mixed offline row chains preserve the strict ordinary route."""

from bounded_authority_verifier import v1
from bounded_authority_verifier.error import _unwrap
from corpus_support import ROOT as CORPUS_ROOT


def test_marker_encoder():
    entry = v1.ConsumptionEntry("chain", 1, bytes(32), bytes(range(32)))
    assert v1.encode_offline_consumption_entry(entry).is_ok


def test_independent_rollover_archives():
    import hashlib
    import json
    import runpy
    from pathlib import Path

    from bounded_authority_verifier.base64url import base64url_decode

    root = CORPUS_ROOT
    folder = root / "application-profiles/offline-chain"
    assert (
        hashlib.sha256((folder / "index.json").read_bytes()).hexdigest()
        == "1daa107f2dd8e959a508925e78c555b1a689f5989c696264f6d3a792111dbe33"
    )
    helpers = runpy.run_path(str(Path(__file__).parent / "conformance/run.py"))
    for case in json.loads((folder / "cases.json").read_bytes()):
        inp = case["input"]
        expected = helpers["_build_export_expected"](inp)
        keys = v1.HistoricalKeyChain(
            tuple(
                helpers["_build_historical_key"](
                    {
                        **k,
                        "valid_before": None
                        if k["valid_before"] == "unbounded"
                        else k["valid_before"],
                    },
                    "offline key",
                )
                for k in inp["keys"]
            )
        )
        obj = v1.ArchivedObject(
            tuple(_unwrap(base64url_decode(c.encode())) for c in inp["chunks"]), inp["version"]
        )
        result = v1.verify_offline_anchored_export(obj, keys, expected)
        assert result.is_ok == (case["expected"]["verdict"] == "valid"), case["id"]
        counted = v1.count_offline_entries(obj, keys)
        assert counted.is_ok == result.is_ok, case["id"]
        if result.is_ok:
            assert result.value[1] == case["expected"]["offline_count"]
            assert counted.value == result.value
            assert v1.verify_anchored_export(obj, keys, expected).is_ok == (result.value[1] == 0)
