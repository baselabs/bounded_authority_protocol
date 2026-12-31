"""Red-capable guards for the budget-window security boundary.

Each case compiles one changed module in memory and requires the certified corpus to detect the
change: at least one corpus verdict must flip. The working tree is never modified.
"""

from __future__ import annotations

import base64
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import bounded_authority_verifier.budget_window as budget_window
from bounded_authority_verifier import HistoricalPublicKey, bounds_new
from bounded_authority_verifier.error import InvalidError, _unwrap
from corpus_support import ROOT as CORPUS_ROOT

_PROFILES = CORPUS_ROOT / "attestation-profiles"


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _mutant(
    original: types.ModuleType, name: str, needle: str, replacement: str
) -> types.ModuleType:
    path = Path(str(original.__file__))
    source = path.read_text()
    assert source.count(needle) == 1, f"{name}: mutation target must occur exactly once"
    module_name = f"bounded_authority_verifier._mutant_{name.replace('-', '_')}"
    module = types.ModuleType(module_name)
    module.__file__ = str(path)
    module.__package__ = "bounded_authority_verifier"
    sys.modules[module_name] = module
    exec(compile(source.replace(needle, replacement, 1), f"<{name}>", "exec"), module.__dict__)
    return module


def _bw_verdicts(module: types.ModuleType) -> list[object]:
    root = _PROFILES / "budget-window/v1"
    profile = json.loads((root / "profile.json").read_text())

    def expected(record: dict[str, Any], bounds: Any) -> Any:
        overrides = record.get("expected_overrides", {})
        values = {**profile["expected"], **overrides}
        key = profile["attestors"][record.get("attestor", "primary")]
        before = overrides.get("attestor_valid_before", key["valid_before"])
        return module.ExpectedBudgetWindow(
            attestor=HistoricalPublicKey(
                overrides.get("attestor_key_id", key["key_id"]),
                _b64(overrides.get("attestor_public_key", key["public_key"])),
                overrides.get("attestor_valid_from", key["valid_from"]),
                None if before == "unbounded" else before,
            ),
            issuer=values["issuer"],
            audience=values["audience"],
            budget=values["budget"],
            unit=values["unit"],
            grant_digest=_b64(values["grant_digest"]),
            min_seq=values["min_seq"],
            max_age=values["max_age"],
            now=values["now"],
            bounds=bounds,
        )

    def facts(record: dict[str, Any]) -> Any:
        compact = record.get("compact", record.get("attestation")).encode()
        if record.get("use_decoded"):
            return module.decode_budget_window(compact).value
        result = module.verify_budget_window(compact, expected(record, _unwrap(bounds_new({}))))
        if not result.is_ok:
            return None
        overrides = dict(record.get("facts_overrides", {}))
        for name in ("digest", "grant_digest", "attestor_key_fingerprint"):
            if name in overrides:
                overrides[name] = _b64(overrides[name])
        return type(result.value)(
            **{
                **{
                    name.removeprefix("_"): getattr(result.value, name.removeprefix("_"))
                    for name in type(result.value).__slots__
                },
                **overrides,
            }
        )

    out: list[object] = []
    for name in (
        "attestation-structure-cases.json",
        "attestation-claim-cases.json",
        "attestation-verification-cases.json",
    ):
        for case in json.loads((root / name).read_text()):
            try:
                bounds = _unwrap(bounds_new(case.get("bounds", {})))
            except InvalidError:
                continue
            compact = case["compact"].encode()
            out.append(module.decode_budget_window(compact, bounds).is_ok)
            out.append(module.verify_budget_window(compact, expected(case, bounds)).is_ok)
    for case in json.loads((root / "headroom-cases.json").read_text()):
        result = module.allotment_headroom(facts(case), case["draw"])
        out.append(result.value if result.is_ok else "exceeded")
    for case in json.loads((root / "equivocation-cases.json").read_text()):
        out.append(module.equivocation(facts(case["a"]), facts(case["b"])))
    for case in json.loads((root / "successor-cases.json").read_text()):
        previous, following = facts(case["predecessor"]), facts(case["successor"])
        if previous is None or following is None:
            out.append("not_run")
        else:
            out.append(module.verify_budget_window_successor(previous, following).is_ok)
    for case in json.loads((root / "grant-digest-cases.json").read_text()):
        compact = (
            profile["grants"][case["input"]["grant"]]["grant"]
            if "grant" in case["input"]
            else case["input"]["compact"]
        ).encode()
        try:
            bounds = _unwrap(bounds_new(case["input"]["bounds"]))
        except InvalidError:
            continue
        result = module.budget_window_grant_digest(compact, bounds)
        out.append(result.value if result.is_ok else None)
    return out


BUDGET_WINDOW_MUTATIONS = [
    ("bw-signature", "if not _ed25519_verify(", "if False and not _ed25519_verify("),
    ("bw-key-id", 'if claims["attestor_key_id"] != key.key_id:', "if False:"),
    ("bw-grant", "if not _bytes_equal(grant, expected.grant_digest):", "if False:"),
    ("bw-now", "if not nbf <= expected.now < exp:", "if False:"),
    ("bw-max-age", "if expected.now - iat > expected.max_age:", "if False:"),
    ("bw-floor", "if seq < expected.min_seq:", "if False:"),
    ("bw-key-lower", "if iat < key.valid_from or nbf < key.valid_from:", "if False:"),
    ("bw-key-upper", "if key.valid_before is not None and exp > key.valid_before:", "if False:"),
    (
        "bw-non-negative",
        'if not 0 <= value <= _unwrap(bounds_resolve(bounds, "integer_magnitude")):',
        'if not value <= _unwrap(bounds_resolve(bounds, "integer_magnitude")):',
    ),
    ("bw-seq-one", '    if ints["seq"] < 1:\n', "    if False:\n"),
    (
        "bw-window",
        'if not ints["window_start"] <= ints["nbf"] < ints["exp"] <= ints["window_end"]:',
        "if False:",
    ),
    ("bw-iat", 'if ints["iat"] > ints["nbf"]:', "if False:"),
    ("bw-headroom", "0 <= draw <= facts.allot:", "0 <= draw <= facts.allot + 1:"),
    ("bw-negative-draw", "_is_int(draw) and 0 <= draw", "_is_int(draw) and -1 <= draw"),
    (
        "bw-facts-shape",
        "if _valid_facts(facts, MAXIMUM_BOUNDS) and _is_int(draw)",
        "if _is_int(draw) and facts is not None",
    ),
    ("bw-successor-seq", "if following.seq <= previous.seq:", "if following.seq < previous.seq:"),
    (
        "bw-successor-window",
        "if not same and following.window_start < previous.window_end:",
        "if False:",
    ),
    (
        "bw-successor-lineage",
        '            _fail("budget window successor: lineage")',
        "            pass",
    ),
    ("bw-equivocation-seq", "        and a.seq == b.seq\n", "        and True\n"),
    (
        "bw-grant-domain",
        "        return _unwrap(sha256(compact))\n\n    return _trying(body)\n\n\n@_closed_shape\ndef budget_window_digest",
        '        return _unwrap(sha256(b"BAP1-GRANT\\x00", compact))\n\n    return _trying(body)\n\n\n@_closed_shape\ndef budget_window_digest',
    ),
]


def test_unmutated_control_matches_the_installed_module() -> None:
    control = _mutant(budget_window, "bw-control", "VERSION = 1\n", "VERSION = 1\n")
    assert _bw_verdicts(control) == _bw_verdicts(budget_window)


@pytest.mark.parametrize(("name", "needle", "replacement"), BUDGET_WINDOW_MUTATIONS)
def test_budget_window_mutant_is_killed(name: str, needle: str, replacement: str) -> None:
    assert _bw_verdicts(_mutant(budget_window, name, needle, replacement)) != _bw_verdicts(
        budget_window
    )
