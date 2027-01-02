"""Conformance runner for the selector float-zero and selector nesting corpora.

Loads the certified corpus from ``priv/conformance/selector-float-zero/``, recomputes every
verdict by driving the SDK's contract-major 1, 2 and 3 surfaces: ``decode_grant``,
``grant_signing_input`` and ``check_envelope``: and requires exact agreement: a rejected or
refused case is the closed error; an accepted decode names the certified ``key_id``; an accepted
signing input is byte-equal to the certified segments. Typed values travel as JSON TEXT
(``operations_json``, ``cast_arguments_json``) and are decoded with the SDK's own tag-preserving
BAP JSON decoder, so a fraction or exponent stays float-tagged. The index.json SHA-256 is
asserted at startup and every listed file is verified against its per-file SHA-256 before any
case runs. This is the independent conformance proof: the SDK is the implementation under test,
the corpus is the arbiter (erratum 6). Every existing corpus verdict is unchanged.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from bounded_authority_verifier import v1, v2, v3
from bounded_authority_verifier.base64url import base64url_decode
from bounded_authority_verifier.error import InvalidError, _unwrap
from bounded_authority_verifier.json_alg import (
    JArray,
    JObject,
    JString,
    Tagged,
    json_decode,
    str_utf8,
    utf8_str,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from corpus_support import CorpusRun, integrity  # noqa: E402

_CORPUS_ROOT = Path(__file__).resolve().parents[2] / "conformance"
_CORPUS = _CORPUS_ROOT / "priv" / "conformance" / "selector-float-zero"
_NESTING_CORPUS = _CORPUS.with_name("selector-nesting")

CERTIFIED_INDEX_SHA256 = "97fd7a99cdbf3acc0a78f5ba1c6556e23a63e0ad66f533e31fd69f82dc5f3003"
NESTING_CERTIFIED_INDEX_SHA256 = "36eba95a04e98d88ecd243a949d5840b28c9c64cf70ebf599e3dc4b15afebe17"
PROFILE_IDENTITY = "bap-selector-float-zero/1"
REVISION = 1
TOTAL_CASES = 161

_MAJORS: dict[int, Any] = {1: v1, 2: v2, 3: v3}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def _load(corpus: Path, pin: str, profile: str, total: int) -> list[dict]:
    integrity(corpus, pin)
    index_bytes = (corpus / "index.json").read_bytes()
    got = hashlib.sha256(index_bytes).hexdigest()
    if got != pin:
        raise AssertionError(f"index.json SHA-256 mismatch: {got}")
    index = json.loads(index_bytes)
    if (
        index["profile"] != profile
        or index["revision"] != REVISION
        or index["total_cases"] != total
    ):
        raise AssertionError("corpus identity mismatch")
    cases: list[dict] = []
    for entry in index["files"]:
        raw = (corpus / entry["path"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise AssertionError(f"{entry['path']}: SHA-256 mismatch")
        if entry["cases"] == 0:
            continue  # profile.json / revision.json: integrity-checked, no cases
        doc_cases = json.loads(raw)["cases"]
        if len(doc_cases) != entry["cases"]:
            raise AssertionError(f"{entry['path']}: case count mismatch")
        cases.extend({**case, "_file": entry["path"]} for case in doc_cases)
    if len(cases) != total:
        raise AssertionError(f"case census {len(cases)} != {total}")
    return cases


def _string(v: Tagged) -> str:
    if not isinstance(v, JString):
        raise AssertionError("operations_json: expected a string")
    return _unwrap(utf8_str(v.v))


def _selector_input(sel: Tagged) -> object:
    """A decoded selector object → the producer's SelectorInput: the kind and path as Python
    strings, the value(s) as the decoder's TAGGED values (the int/float tag is the subject)."""
    if not isinstance(sel, JObject):
        raise AssertionError("operations_json: selector object")
    out: dict[str, object] = {}
    for key, value in sel.v.items():
        if key == "kind":
            out[key] = _string(value)
        elif key == "path":
            if not isinstance(value, JArray):
                raise AssertionError("operations_json: path array")
            out[key] = tuple(_string(seg) for seg in value.v)
        elif key == "values":
            if not isinstance(value, JArray):
                raise AssertionError("operations_json: values array")
            out[key] = tuple(value.v)
        else:
            out[key] = value
    return out


def _operations(mod: Any, operations_json: str) -> tuple[Any, ...]:
    ops = _unwrap(json_decode(_unwrap(str_utf8(operations_json))))
    if not isinstance(ops, JArray):
        raise AssertionError("operations_json: array")
    built = []
    for op in ops.v:
        if not isinstance(op, JObject) or not isinstance(op.v.get("selectors"), JArray):
            raise AssertionError("operations_json: operation object")
        selectors = op.v["selectors"]
        require(
            isinstance(selectors, JArray), "conformance invariant: isinstance(selectors, JArray)"
        )
        built.append(
            mod.OperationInput(
                name=_string(op.v["name"]),
                selectors=tuple(_selector_input(s) for s in selectors.v),
            )
        )
    return tuple(built)


def _signing_input(mod: Any, inp: dict) -> Any:
    return mod.grant_signing_input(
        mod.GrantProducer(
            key_id=inp["key_id"],
            issuer=inp["issuer"],
            grant_id=inp["grant_id"],
            audiences=tuple(inp["audiences"]),
            issued_at=inp["issued_at"],
            not_before=inp["not_before"],
            expires_at=inp["expires_at"],
            holder_thumbprint=inp["holder_thumbprint"],
            operations=_operations(mod, inp["operations_json"]),
        )
    )


def _check_envelope(mod: Any, inp: dict) -> Any:
    e = inp["expected"]
    if "nonce" in e:
        raise AssertionError("envelope: this corpus carries no nonce")
    ti = e["trusted_issuer"]
    return mod.check_envelope(
        _unwrap(str_utf8(inp["grant"])),
        _unwrap(str_utf8(inp["proof"])),
        mod.ExpectedRequest(
            trusted_issuer=mod.TrustedIssuer(
                key_id=ti["key_id"],
                public_key=_unwrap(base64url_decode(ti["public_key"].encode())),
            ),
            issuer=e["issuer"],
            audience=e["audience"],
            method=e["method"],
            target_uri=e["target_uri"],
            invocation_id=e["invocation_id"],
            operation=e["operation"],
            cast_arguments=_unwrap(json_decode(_unwrap(str_utf8(e["cast_arguments_json"])))),
            evaluation_time=e["evaluation_time"],
            clock_skew=e["clock_skew"],
            proof_max_age=e["proof_max_age"],
            nonce=mod.NonceNotRequired(),
        ),
    )


def _compute(case: dict) -> dict:
    mod = _MAJORS[case["major"]]
    surface = case["surface"]
    inp = case["input"]
    try:
        if surface == "decode_grant":
            result = mod.decode_grant(_unwrap(str_utf8(inp["compact"])))
        elif surface == "grant_signing_input":
            result = _signing_input(mod, inp)
        elif surface == "check_envelope":
            result = _check_envelope(mod, inp)
        else:
            raise AssertionError(f"{case['id']}: unknown surface {surface}")
    except InvalidError:
        return {"verdict": "invalid"}
    if not result.is_ok:
        return {"verdict": "invalid"}
    actual = {"verdict": "valid"}
    if surface == "decode_grant":
        actual["key_id"] = result.value.key_id
    if surface == "grant_signing_input":
        protected = _unwrap(utf8_str(result.value.protected_segment))
        payload = _unwrap(utf8_str(result.value.payload_segment))
        actual.update(
            protected_segment=protected, payload_segment=payload, message=f"{protected}.{payload}"
        )
    return actual


def run_all() -> dict:
    return _run(_CORPUS, CERTIFIED_INDEX_SHA256, PROFILE_IDENTITY, TOTAL_CASES)


def run_selector_nesting() -> dict:
    return _run(_NESTING_CORPUS, NESTING_CERTIFIED_INDEX_SHA256, "bap-selector-nesting/1", 27)


def _run(corpus: Path, pin: str, profile: str, total: int) -> dict:
    cases = _load(corpus, pin, profile, total)
    execution = CorpusRun(corpus, pin)
    failures: list[str] = []
    rejected = accepted = 0
    for case in cases:
        actual = _compute(case)
        execution.record(case["id"], actual, case["_file"])
        if any(actual.get(k) != v for k, v in case["expected"].items()):
            failures.append(f"{case['id']}: expected {case['expected']['verdict']}")
            continue
        if case["expected"]["verdict"] == "valid":
            accepted += 1
        else:
            rejected += 1
    execution.finish()
    return {
        "pass": rejected + accepted,
        "fail": len(failures),
        "total": len(cases),
        "failures": failures,
        "rejected": rejected,
        "accepted": accepted,
    }


if __name__ == "__main__":
    failed = False
    for name, run in (("selector-float-zero", run_all), ("selector-nesting", run_selector_nesting)):
        summary = run()
        print(
            f"{name}: {summary['pass']}/{summary['total']} cases agree "
            f"({summary['rejected']} rejected, {summary['accepted']} accepted)"
        )
        for failure in summary["failures"]:
            print(f"  - {failure}")
        failed |= bool(summary["fail"])
    raise SystemExit(int(failed))
