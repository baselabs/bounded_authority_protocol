#!/usr/bin/env python3
"""Conformance runner for the v3 profile of ``bounded_authority_verifier``.

Loads the published v3 corpus from ``priv/conformance/v3/corpus/`, recomputes EVERY verdict from
scratch by calling the v3 SDK facade (``bounded_authority_verifier.v3``), and asserts agreement on
all 292 cases. Asserts the ``index.json`` SHA-256 at startup (certified index SHA-256 binding (documentation/topics/implementers/conformance-contract.md): the SDK binds to the
exact corpus it was certified against). Runs the two-boundary key census (imported == declared,
verify-import ⊇ expected-verify-keys) over the ES256 verify boundary.

Corpus integrity beyond the index pin: every raw sidecar's recorded SHA-256 is verified, the
revision sidecar's SHA-256 + closed shape + monotone integer revision are verified, the loaded
case count must equal the index total, and every ``tamper`` case's recorded verbatim input is
audited against the tamper-derived input (byte-for-byte re-derivation from its base case).

This is the independent conformance proof: the SDK is the implementation under test, the corpus is
the arbiter. A disagreement aborts nonzero with the case id + the expected/actual verdict.

Derivation: the corpus is the published normative artifact; the runner is a consumer. The SDK facade
was derived from spec/bap-v3.md + the incorporated v1/v2 sections + RFCs; this runner exercises it.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, NoReturn

from bounded_authority_verifier.error import _unwrap

# Locate the package and corpus inside the SDK root, three parents above this file.
_HERE = Path(__file__).resolve()
_CORPUS_ROOT = _HERE.parents[2] / "conformance"
_SRC = _HERE.parents[2] / "src"
sys.path.insert(0, str(_SRC))
sys.path.insert(0, str(_HERE.parents[1]))

from bounded_authority_verifier import v3  # noqa: E402
from bounded_authority_verifier.base64url import base64url_decode, base64url_encode  # noqa: E402
from bounded_authority_verifier.ed25519 import sha256  # noqa: E402
from bounded_authority_verifier.error import InvalidError  # noqa: E402
from bounded_authority_verifier.jcs import jcs_encode  # noqa: E402
from bounded_authority_verifier.json_alg import (  # noqa: E402
    JArray,
    JBool,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    Tagged,
    json_decode,
    str_utf8,
    utf8_str,
)
from bounded_authority_verifier.uri import uri_normalize  # noqa: E402
from corpus_support import (  # noqa: E402
    CorpusRun,
    collect_input_keys,
    computed,
    integrity,
    observe_imports,
)

CORPUS_DIR = _CORPUS_ROOT / "priv" / "conformance" / "v3" / "corpus"
# The certified index.json SHA-256 (certified index SHA-256 binding
# (documentation/topics/implementers/conformance-contract.md)). The complete Hex corpus tree
# is vendored inside this SDK; an input mismatch fails closed (self-contained SDK distribution contract).
CERTIFIED_INDEX_SHA = "a5c8075e7534345c3bb6611d0b40292904bcfa3af0702e07ae014fa66926433c"

_input_fingerprints: set[str] = set()

INVALID = object()  # sentinel: any genuine protocol rejection maps to this


def _b64d(s: str) -> bytes:
    return _unwrap(base64url_decode(_unwrap(str_utf8(s))))


def _b64e(b: bytes) -> str:
    return _unwrap(utf8_str(_unwrap(base64url_encode(b))))


def abort(msg: str) -> NoReturn:
    print(f"conformance: {msg}", file=sys.stderr)
    raise SystemExit(1)


# ---- corpus loading ----


def load_corpus() -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, bytes]]:
    integrity(CORPUS_DIR, CERTIFIED_INDEX_SHA)
    index_path = CORPUS_DIR / "index.json"
    index_raw = index_path.read_bytes()
    # certified index SHA-256 binding (documentation/topics/implementers/conformance-contract.md): assert the
    # index.json SHA-256 matches the certified snapshot.
    index_sha = hashlib.sha256(index_raw).hexdigest()
    if index_sha != CERTIFIED_INDEX_SHA:
        abort(f"index.json SHA mismatch: got {index_sha}, certified {CERTIFIED_INDEX_SHA}")
    index = json.loads(index_raw.decode("utf8"))
    total_cases = index["total_cases"]
    cases: list[dict[str, Any]] = []
    raws: dict[str, bytes] = {}
    for entry in index["files"]:
        path = entry["path"]
        if path.endswith(".raw"):
            raws[path] = (CORPUS_DIR / path).read_bytes()
            continue
        # The revision sidecar occupies the one reserved non-case JSON path: verify its SHA
        # (no agreement backstop) and its closed shape; it declares zero cases.
        if path == "revision.json":
            sidecar_raw = (CORPUS_DIR / path).read_bytes()
            sha = entry.get("sha256_base64url")
            if not sha or _b64e(_unwrap(sha256(sidecar_raw))) != sha:
                abort("revision.json: hash mismatch")
            sidecar = json.loads(sidecar_raw.decode("utf8"))
            if sorted(sidecar.keys()) != ["format", "generated_from", "revision"]:
                abort("revision.json: closed member set")
            if sidecar["format"] != "bounded-authority-protocol-v3-conformance-corpus-revision":
                abort("revision.json: format")
            if entry.get("cases") != 0:
                abort("revision.json: case-free declaration")
            if (
                not isinstance(sidecar["revision"], int)
                or isinstance(sidecar["revision"], bool)
                or sidecar["revision"] < 1
            ):
                abort("revision.json: monotone integer revision")
            source = sidecar["generated_from"]
            if not isinstance(source, str) or not 1 <= len(source) <= 256:
                abort("revision.json: generated_from provenance string")
            continue
        file_json = json.loads((CORPUS_DIR / path).read_text("utf8"))
        cases.extend({**case, "_file": path} for case in file_json["cases"])
    if len(cases) != total_cases:
        abort(f"corpus case count mismatch: index says {total_cases}, loaded {len(cases)}")
    # Verify each raw sidecar's recorded SHA.
    for entry in index["files"]:
        path = entry["path"]
        if not path.endswith(".raw"):
            continue
        sha = entry.get("sha256_base64url")
        if not sha:
            abort(f"raw {path}: missing hash")
        if _b64e(_unwrap(sha256(raws[path]))) != sha:
            abort(f"raw {path}: hash mismatch")
    return index, cases, raws


# ---- tamper application (mirrors the corpus tamper_target_bytes discipline) ----


def apply_tamper(
    base_input: dict[str, Any], tamper: dict[str, Any], raws: dict[str, bytes]
) -> dict[str, Any]:
    target = tamper.get("target")
    xor = tamper.get("xor", 0)
    byte_index = tamper["byte_index"]
    inp = json.loads(json.dumps(base_input))  # deep copy

    def flip(b: bytes) -> bytes:
        if byte_index < 0 or byte_index >= len(b):
            abort(f"tamper byte_index {byte_index} out of range (len {len(b)})")
        out = bytearray(b)
        out[byte_index] = (out[byte_index] ^ xor) & 0xFF
        return bytes(out)

    def b64flip(enc: str) -> str:
        return _b64e(flip(_b64d(enc)))

    if target in (None, "input.text"):
        if isinstance(inp.get("text"), str):
            inp["text"] = _unwrap(utf8_str(flip(_unwrap(str_utf8(inp["text"])))))
            return inp
        if isinstance(inp.get("base64url"), str):
            inp["base64url"] = b64flip(inp["base64url"])
            return inp
    if target == "input.base64url" and isinstance(inp.get("base64url"), str):
        inp["base64url"] = b64flip(inp["base64url"])
        return inp
    if target == "compact" and isinstance(inp.get("compact"), str):
        inp["compact"] = _unwrap(utf8_str(flip(_unwrap(str_utf8(inp["compact"])))))
        return inp
    if target == "grant" and isinstance(inp.get("grant"), str):
        inp["grant"] = _unwrap(utf8_str(flip(_unwrap(str_utf8(inp["grant"])))))
        return inp
    if target == "proof" and isinstance(inp.get("proof"), str):
        inp["proof"] = _unwrap(utf8_str(flip(_unwrap(str_utf8(inp["proof"])))))
        return inp
    m = re.match(r"^(rows|chunks)\[(\d+)\]$", str(target))
    if m:
        key = m.group(1)
        i = int(m.group(2))
        lst = inp.get(key)
        if isinstance(lst, list) and i < len(lst) and isinstance(lst[i], str):
            lst[i] = b64flip(lst[i])
            return inp
    abort(f"unresolved tamper target {target}")


# ---- input extraction helpers ----


def fetch_binary(inp: dict[str, Any], key: str, ctx: str) -> str:
    v = inp.get(key)
    if not isinstance(v, str):
        abort(f"{ctx}: missing {key}")
    return v


def b64_field(inp: dict[str, Any], key: str, ctx: str) -> bytes:
    return _b64d(fetch_binary(inp, key, ctx))


def int_field(inp: dict[str, Any], key: str, ctx: str) -> int:
    v = inp.get(key)
    if not isinstance(v, int) or isinstance(v, bool):
        abort(f"{ctx}: integer {key}")
    return v


def input_bytes(inp: dict[str, Any], raws: dict[str, bytes], ctx: str) -> bytes:
    if isinstance(inp.get("text"), str):
        return _unwrap(str_utf8(inp["text"]))
    if isinstance(inp.get("base64url"), str):
        return _b64d(inp["base64url"])
    if isinstance(inp.get("raw_file"), str):
        b = raws.get(inp["raw_file"])
        if b is None:
            abort(f"{ctx}: missing raw_file")
        return b
    abort(f"{ctx}: no input bytes")


def input_public_key(inp: dict[str, Any], ctx: str) -> bytes:
    return _b64d(fetch_binary(inp, "public_key", ctx))


def byte_list(inp: dict[str, Any], key: str, ctx: str) -> list[bytes]:
    lst = inp.get(key)
    if not isinstance(lst, list):
        abort(f"{ctx}: list {key}")
    return [_b64d(item) for item in lst]


# ---- surface dispatch ----


def _run_thunk(fn):
    try:
        return fn()
    except InvalidError:
        return INVALID


def dispatch(surface: str, inp: dict[str, Any], raws: dict[str, bytes]) -> Any:
    collect_input_keys(inp, _input_fingerprints, major=3)
    if surface.startswith("jwk.") and isinstance(inp.get("text"), str):
        # Text-form keys cross the input boundary only after JWK decoding succeeds.
        key = _run_thunk(lambda: _unwrap(v3.jwk_decode_public(_unwrap(str_utf8(inp["text"])))))
        if key is not INVALID:
            collect_input_keys({"public_key": _b64e(key)}, _input_fingerprints, major=3)

    if surface == "json.decode":
        b = input_bytes(inp, raws, "json.decode")
        v = _run_thunk(lambda: _unwrap(json_decode(b)))
        return INVALID if v is INVALID else {"value": _tagged_to_js(v)}
    if surface == "base64url.decode":
        if isinstance(inp.get("base64url"), str):
            segment = inp["base64url"]
        else:
            segment = _unwrap(utf8_str(input_bytes(inp, {}, "base64url.decode")))
        if len(segment) == 0:
            return INVALID
        decoded = _run_thunk(lambda: _b64d(segment))
        return INVALID if decoded is INVALID else {"decoded": _unwrap(utf8_str(decoded))}
    if surface == "jcs.encode":
        b = input_bytes(inp, raws, "jcs.encode")
        encoded = _run_thunk(lambda: _unwrap(jcs_encode(_unwrap(json_decode(b)))))
        return INVALID if encoded is INVALID else {"encoded": _unwrap(utf8_str(encoded))}
    if surface == "uri.normalize":
        b = input_bytes(inp, raws, "uri.normalize")
        r = _run_thunk(lambda: uri_normalize(b))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {"normalized": _unwrap(utf8_str(r.value))}
    if surface == "jwk.encode_public":
        raw = input_public_key(inp, "jwk.encode_public")
        encoded = _run_thunk(lambda: _unwrap(v3.jwk_encode_public(raw)))
        return INVALID if encoded is INVALID else {"encoded": _unwrap(utf8_str(encoded))}
    if surface == "jwk.decode_public":
        b = input_bytes(inp, raws, "jwk.decode_public")
        r = _run_thunk(lambda: v3.jwk_decode_public(b))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {"public_key": _b64e(r.value)}
    if surface == "jwk.thumbprint_preimage":
        b = input_bytes(inp, raws, "jwk.thumbprint_preimage")
        r = _run_thunk(lambda: _unwrap(v3.thumbprint_preimage(_unwrap(v3.jwk_from_json(b)))))
        return INVALID if r is INVALID else {"preimage": _unwrap(utf8_str(r))}
    if surface == "jwk.thumbprint":
        b = input_bytes(inp, raws, "jwk.thumbprint")
        r = _run_thunk(lambda: _unwrap(v3.thumbprint(_unwrap(v3.jwk_from_json(b)))))
        return INVALID if r is INVALID else {"thumbprint": r}
    if surface == "jwk.thumbprint_raw":
        b = input_bytes(inp, raws, "jwk.thumbprint_raw")
        r = _run_thunk(lambda: _unwrap(v3.thumbprint_raw(_unwrap(v3.jwk_from_json(b)))))
        return INVALID if r is INVALID else {"thumbprint_raw": _b64e(r)}
    if surface == "jwk.public_key_thumbprint_raw":
        raw = input_public_key(inp, "jwk.public_key_thumbprint_raw")
        r = _run_thunk(lambda: _unwrap(v3.public_key_thumbprint_raw(raw)))
        return INVALID if r is INVALID else {"thumbprint_raw": _b64e(r)}
    if surface == "bounds.new":
        overrides = inp.get("overrides", {})
        r = _run_thunk(lambda: _unwrap(v3.bounds_new(overrides)))
        return INVALID if r is INVALID else {"bounds": overrides}
    if surface == "untrusted_key_locator":
        compact = _unwrap(str_utf8(fetch_binary(inp, "compact", "untrusted_key_locator")))
        r = _run_thunk(lambda: v3.untrusted_key_locator(compact))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {"kid": r.value.key_id}
    if surface == "grant_signing_input":
        r = _run_thunk(lambda: v3.grant_signing_input(_build_grant_producer(inp)))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {
            "protected_segment": _unwrap(utf8_str(r.value.protected_segment)),
            "payload_segment": _unwrap(utf8_str(r.value.payload_segment)),
            "message": f"{_unwrap(utf8_str(r.value.protected_segment))}.{_unwrap(utf8_str(r.value.payload_segment))}",
        }
    if surface == "proof_signing_input":
        r = _run_thunk(lambda: v3.proof_signing_input(_build_proof_producer(inp)))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {
            "protected_segment": _unwrap(utf8_str(r.value.protected_segment)),
            "payload_segment": _unwrap(utf8_str(r.value.payload_segment)),
            "message": f"{_unwrap(utf8_str(r.value.protected_segment))}.{_unwrap(utf8_str(r.value.payload_segment))}",
        }
    if surface == "boundary_anchor_signing_input":
        r = _run_thunk(
            lambda: v3.boundary_anchor_signing_input(
                v3.BoundaryAnchorProducer(
                    anchor_id=fetch_binary(inp, "anchor_id", "boundary_anchor_signing_input"),
                    anchored_at=int_field(inp, "anchored_at", "boundary_anchor_signing_input"),
                    chain_id=fetch_binary(inp, "chain_id", "boundary_anchor_signing_input"),
                    sequence=int_field(inp, "sequence", "boundary_anchor_signing_input"),
                    chain_hash=b64_field(inp, "chain_hash", "boundary_anchor_signing_input"),
                    key_id=fetch_binary(inp, "key_id", "boundary_anchor_signing_input"),
                    public_key=b64_field(inp, "public_key", "boundary_anchor_signing_input"),
                )
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        return {
            "protected_segment": _unwrap(utf8_str(r.value.protected_segment)),
            "payload_segment": _unwrap(utf8_str(r.value.payload_segment)),
            "message": f"{_unwrap(utf8_str(r.value.protected_segment))}.{_unwrap(utf8_str(r.value.payload_segment))}",
        }
    if surface == "key_transition_signing_input":
        r = _run_thunk(
            lambda: v3.key_transition_signing_input(
                v3.KeyTransitionProducer(
                    transition_id=fetch_binary(
                        inp, "transition_id", "key_transition_signing_input"
                    ),
                    chain_id=fetch_binary(inp, "chain_id", "key_transition_signing_input"),
                    effective_at=int_field(inp, "effective_at", "key_transition_signing_input"),
                    current_key_id=fetch_binary(
                        inp, "current_key_id", "key_transition_signing_input"
                    ),
                    current_public_key=b64_field(
                        inp, "current_public_key", "key_transition_signing_input"
                    ),
                    next_key_id=fetch_binary(inp, "next_key_id", "key_transition_signing_input"),
                    next_public_key=b64_field(
                        inp, "next_public_key", "key_transition_signing_input"
                    ),
                )
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        return {
            "protected_segment": _unwrap(utf8_str(r.value.protected_segment)),
            "payload_segment": _unwrap(utf8_str(r.value.payload_segment)),
            "message": f"{_unwrap(utf8_str(r.value.protected_segment))}.{_unwrap(utf8_str(r.value.payload_segment))}",
        }
    if surface == "assemble_compact":
        kind = fetch_binary(inp, "kind", "assemble_compact")
        r = _run_thunk(
            lambda: v3.assemble_compact(
                v3.SigningInput(
                    kind=kind,
                    protected_segment=_unwrap(
                        str_utf8(fetch_binary(inp, "protected_segment", "assemble_compact"))
                    ),
                    payload_segment=_unwrap(
                        str_utf8(fetch_binary(inp, "payload_segment", "assemble_compact"))
                    ),
                ),
                b64_field(inp, "signature", "assemble_compact"),
            )
        )
        return INVALID if (r is INVALID or not r.is_ok) else {"compact": _unwrap(utf8_str(r.value))}
    if surface == "decode_grant":
        compact = _unwrap(str_utf8(fetch_binary(inp, "compact", "decode_grant")))
        r = _run_thunk(lambda: v3.decode_grant(compact))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {"key_id": r.value.key_id}
    if surface == "decode_proof":
        compact = _unwrap(str_utf8(fetch_binary(inp, "compact", "decode_proof")))
        r = _run_thunk(lambda: v3.decode_proof(compact))
        if r is INVALID or not r.is_ok:
            return INVALID
        return {"proof_id": r.value.proof_id}
    if surface == "encode_consumption_entry":
        r = _run_thunk(
            lambda: v3.encode_consumption_entry(
                v3.ConsumptionEntry(
                    chain_id=fetch_binary(inp, "chain_id", "encode_consumption_entry"),
                    sequence=int_field(inp, "sequence", "encode_consumption_entry"),
                    previous_hash=b64_field(inp, "previous_hash", "encode_consumption_entry"),
                    commitment=b64_field(inp, "commitment", "encode_consumption_entry"),
                )
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        # The v3 corpus encodes the canonical row bytes in the verdict as unpadded base64url
        # (the v2 corpus carried the raw JSON text: a certified per-major representation
        # choice; the runner consumes the corpus's spelling).
        return {"bytes": _b64e(r.value.bytes_), "hash": _b64e(r.value.hash_)}
    if surface == "check_chain":
        rows = tuple(byte_list(inp, "rows", "check_chain"))
        expected = v3.ExpectedChain(
            chain_id=fetch_binary(inp, "chain_id", "check_chain"),
            first_sequence=int_field(inp, "first_sequence", "check_chain"),
            last_sequence=int_field(inp, "last_sequence", "check_chain"),
            row_count=int_field(inp, "row_count", "check_chain"),
            previous_hash=b64_field(inp, "previous_hash", "check_chain"),
            last_hash=b64_field(inp, "last_hash", "check_chain"),
        )
        chain = v3.ChainInput(
            rows=rows,
            chain_id=expected.chain_id,
            first_sequence=expected.first_sequence,
            last_sequence=expected.last_sequence,
            row_count=expected.row_count,
            previous_hash=expected.previous_hash,
            last_hash=expected.last_hash,
        )
        r = _run_thunk(lambda: v3.check_chain(chain, expected))
        if r is INVALID or not r.is_ok:
            return INVALID
        if r.value.chain_id != expected.chain_id:
            abort("check_chain: chain_id fact")
        if r.value.row_count != expected.row_count:
            abort("check_chain: row_count fact")
        if r.value.trust != "not_evaluated":
            abort("conformance invariant: r.value.trust == 'not_evaluated'")
        # The v3 valid verdicts carry fact fields (the v1 corpus carried bare verdicts here).
        return {"chain_id": r.value.chain_id}
    if surface == "request_digest":
        operation = fetch_binary(inp, "operation", "request_digest")
        cast_args = _js_to_tagged(inp["cast_arguments"])
        r = _run_thunk(lambda: v3.request_digest(operation, cast_args))
        return INVALID if (r is INVALID or not r.is_ok) else {"digest": _b64e(r.value)}
    if surface == "verify_grant":
        r = _run_thunk(
            lambda: v3.verify_grant(
                _unwrap(str_utf8(fetch_binary(inp, "compact", "verify_grant"))),
                v3.TrustedIssuer(
                    key_id=fetch_binary(inp, "key_id", "verify_grant"),
                    public_key=b64_field(inp, "public_key", "verify_grant"),
                ),
                v3.ExpectedGrant(
                    issuer=fetch_binary(inp, "issuer", "verify_grant"),
                    audience=fetch_binary(inp, "audience", "verify_grant"),
                    evaluation_time=int_field(inp, "evaluation_time", "verify_grant"),
                    clock_skew=int_field(inp, "clock_skew", "verify_grant"),
                ),
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        if r.value.version != 3:
            abort("verify_grant: version fact")
        if r.value.authorization != "not_evaluated":
            abort("conformance invariant: r.value.authorization == 'not_evaluated'")
        f = r.value
        return {
            "version": f.version,
            "issuer": f.issuer,
            "grant_id": f.grant_id,
            "issuer_key_fingerprint": _b64e(f.issuer_key_fingerprint),
            "holder_thumbprint": _b64e(f.holder_thumbprint),
            "matched_audience": f.matched_audience,
            "issued_at": f.issued_at,
            "not_before": f.not_before,
            "expires_at": f.expires_at,
            "authorization": f.authorization,
        }
    if surface == "verify_historical_anchor":
        key = _build_historical_key(inp.get("key") or {}, "verify_historical_anchor key")
        expected = _build_expected_anchor(
            inp.get("expected") or {}, "verify_historical_anchor expected"
        )
        r = _run_thunk(
            lambda: v3.verify_historical_anchor(
                _unwrap(str_utf8(fetch_binary(inp, "compact", "verify_historical_anchor"))),
                key,
                expected,
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        if r.value.anchor_id != expected.anchor_id:
            abort("anchor: anchor_id fact")
        if r.value.sequence != expected.sequence:
            abort("anchor: sequence fact")
        if r.value.chain_hash != expected.chain_hash:
            abort("anchor: chain_hash fact")
        if r.value.key_fingerprint != expected.key_fingerprint:
            abort("anchor: key_fingerprint fact")
        if r.value.trust != "not_evaluated":
            abort("conformance invariant: r.value.trust == 'not_evaluated'")
        return {"anchor_id": r.value.anchor_id}
    if surface == "verify_key_transition":
        current = _build_historical_key(
            inp.get("current_key") or {}, "verify_key_transition current"
        )
        nxt = _build_historical_key(inp.get("next_key") or {}, "verify_key_transition next")
        expected = _build_expected_transition(
            inp.get("expected") or {}, "verify_key_transition expected"
        )
        r = _run_thunk(
            lambda: v3.verify_key_transition(
                _unwrap(str_utf8(fetch_binary(inp, "compact", "verify_key_transition"))),
                current,
                nxt,
                expected,
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        if r.value.transition_id != expected.transition_id:
            abort("transition: transition_id fact")
        if r.value.current_key_fingerprint != expected.current_key_fingerprint:
            abort("transition: current fingerprint fact")
        if r.value.next_key_fingerprint != expected.next_key_fingerprint:
            abort("transition: next fingerprint fact")
        if r.value.trust != "not_evaluated":
            abort("conformance invariant: r.value.trust == 'not_evaluated'")
        return {"transition_id": r.value.transition_id}
    if surface == "check_envelope":
        expected = inp.get("expected") or {}
        ti = expected.get("trusted_issuer") or {}
        cast_args = _js_to_tagged(expected["cast_arguments"])
        nonce = _build_nonce(expected.get("nonce"))
        r = _run_thunk(
            lambda: v3.check_envelope(
                _unwrap(str_utf8(fetch_binary(inp, "grant", "check_envelope"))),
                _unwrap(str_utf8(fetch_binary(inp, "proof", "check_envelope"))),
                v3.ExpectedRequest(
                    trusted_issuer=v3.TrustedIssuer(
                        key_id=fetch_binary(ti, "key_id", "check_envelope"),
                        public_key=b64_field(ti, "public_key", "check_envelope"),
                    ),
                    issuer=fetch_binary(expected, "issuer", "check_envelope"),
                    audience=fetch_binary(expected, "audience", "check_envelope"),
                    method=fetch_binary(expected, "method", "check_envelope"),
                    target_uri=fetch_binary(expected, "target_uri", "check_envelope"),
                    invocation_id=fetch_binary(expected, "invocation_id", "check_envelope"),
                    operation=fetch_binary(expected, "operation", "check_envelope"),
                    cast_arguments=cast_args,
                    evaluation_time=int_field(expected, "evaluation_time", "check_envelope"),
                    clock_skew=int_field(expected, "clock_skew", "check_envelope"),
                    proof_max_age=int_field(expected, "proof_max_age", "check_envelope"),
                    nonce=nonce,
                ),
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        if r.value.version != 3:
            abort("check_envelope: version fact")
        if r.value.authorization != "not_evaluated":
            abort("conformance invariant: r.value.authorization == 'not_evaluated'")
        return {}
    if surface == "encode_anchored_export":
        rows = tuple(byte_list(inp, "rows", "encode_anchored_export"))
        transitions_list = inp.get("transitions") or []
        transitions = tuple(_unwrap(str_utf8(t)) for t in transitions_list)
        # The v3 encode cases carry no expected.digest/object_version (both are ENCODE OUTPUTS,
        # asserted in the verdict); the runner must not require them on this surface.
        full_expected = _build_export_expected(inp, for_encode=True)
        chain = full_expected.chain
        r = _run_thunk(
            lambda: v3.encode_anchored_export(
                v3.AnchoredExportInput(
                    rows=rows,
                    start_anchor=_unwrap(
                        str_utf8(fetch_binary(inp, "start_anchor", "encode_anchored_export"))
                    ),
                    end_anchor=_unwrap(
                        str_utf8(fetch_binary(inp, "end_anchor", "encode_anchored_export"))
                    ),
                    transitions=transitions,
                    chain_id=chain.chain_id,
                    first_sequence=chain.first_sequence,
                    last_sequence=chain.last_sequence,
                    row_count=chain.row_count,
                    previous_hash=chain.previous_hash,
                    last_hash=chain.last_hash,
                ),
                full_expected,
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        return {"digest": _b64e(r.value.digest), "byte_count": len(r.value.archive)}
    if surface == "verify_anchored_export":
        chunks = tuple(byte_list(inp, "chunks", "verify_anchored_export"))
        version = fetch_binary(inp, "version", "verify_anchored_export")
        keys = tuple(
            _build_historical_key(k, f"verify_anchored_export key {i}")
            for i, k in enumerate(inp.get("keys") or [])
        )
        expected = _build_export_expected(inp)
        r = _run_thunk(
            lambda: v3.verify_anchored_export(
                v3.ArchivedObject(chunks=chunks, version=version),
                v3.HistoricalKeyChain(keys=keys),
                expected,
            )
        )
        if r is INVALID or not r.is_ok:
            return INVALID
        if r.value.chain_id != expected.chain.chain_id:
            abort("export: chain_id fact")
        if r.value.row_count != expected.chain.row_count:
            abort("export: row_count fact")
        if r.value.trust != "not_evaluated":
            abort("conformance invariant: r.value.trust == 'not_evaluated'")
        if r.value.authorization != "not_evaluated":
            abort("conformance invariant: r.value.authorization == 'not_evaluated'")
        return {"chain_id": r.value.chain_id}
    abort(f"unknown surface: {surface}")


def _build_grant_producer(inp: dict[str, Any]) -> v3.GrantProducer:
    return v3.GrantProducer(
        key_id=fetch_binary(inp, "key_id", "grant_signing_input"),
        issuer=fetch_binary(inp, "issuer", "grant_signing_input"),
        grant_id=fetch_binary(inp, "grant_id", "grant_signing_input"),
        audiences=inp.get("audiences"),
        issued_at=int_field(inp, "issued_at", "grant_signing_input"),
        not_before=int_field(inp, "not_before", "grant_signing_input"),
        expires_at=int_field(inp, "expires_at", "grant_signing_input"),
        holder_thumbprint=fetch_binary(inp, "holder_thumbprint", "grant_signing_input"),
        operations=tuple(
            v3.OperationInput(name=op["name"], selectors=tuple(op["selectors"]))
            for op in inp.get("operations", [])
        ),
    )


def _build_proof_producer(inp: dict[str, Any]) -> v3.ProofProducer:
    cast_args = _js_to_tagged(inp["cast_arguments"])
    return v3.ProofProducer(
        holder_public_key=b64_field(inp, "holder_public_key", "proof_signing_input"),
        proof_id=fetch_binary(inp, "proof_id", "proof_signing_input"),
        method=fetch_binary(inp, "method", "proof_signing_input"),
        target_uri=fetch_binary(inp, "target_uri", "proof_signing_input"),
        issued_at=int_field(inp, "issued_at", "proof_signing_input"),
        invocation_id=fetch_binary(inp, "invocation_id", "proof_signing_input"),
        operation=fetch_binary(inp, "operation", "proof_signing_input"),
        grant_compact=_unwrap(str_utf8(fetch_binary(inp, "grant_compact", "proof_signing_input"))),
        cast_arguments=cast_args,
        nonce=inp.get("nonce"),
    )


def _build_historical_key(k: dict[str, Any], ctx: str) -> v3.HistoricalPublicKey:
    vb = k.get("valid_before")
    return v3.HistoricalPublicKey(
        key_id=fetch_binary(k, "key_id", ctx),
        public_key=b64_field(k, "public_key", ctx),
        valid_from=int_field(k, "valid_from", ctx),
        valid_before=None if vb is None else vb,
    )


def _build_expected_anchor(e: dict[str, Any], ctx: str) -> v3.ExpectedAnchor:
    return v3.ExpectedAnchor(
        anchor_id=fetch_binary(e, "anchor_id", ctx),
        anchored_at=int_field(e, "anchored_at", ctx),
        chain_id=fetch_binary(e, "chain_id", ctx),
        sequence=int_field(e, "sequence", ctx),
        chain_hash=b64_field(e, "chain_hash", ctx),
        key_id=fetch_binary(e, "key_id", ctx),
        key_fingerprint=b64_field(e, "key_fingerprint", ctx),
    )


def _build_expected_transition(e: dict[str, Any], ctx: str) -> v3.ExpectedKeyTransition:
    return v3.ExpectedKeyTransition(
        transition_id=fetch_binary(e, "transition_id", ctx),
        chain_id=fetch_binary(e, "chain_id", ctx),
        effective_at=int_field(e, "effective_at", ctx),
        current_key_id=fetch_binary(e, "current_key_id", ctx),
        current_key_fingerprint=b64_field(e, "current_key_fingerprint", ctx),
        next_key_id=fetch_binary(e, "next_key_id", ctx),
        next_key_fingerprint=b64_field(e, "next_key_fingerprint", ctx),
    )


def _build_nonce(nonce: Any) -> v3.NonceNotRequired | v3.NonceRequired:
    if nonce is None:
        return v3.NonceNotRequired()
    if isinstance(nonce, dict) and isinstance(nonce.get("required"), str):
        return v3.NonceRequired(value=nonce["required"])
    abort("check_envelope: expected nonce shape")


def _build_export_expected(inp: dict[str, Any], for_encode: bool = False) -> v3.ExpectedExport:
    expected = inp.get("expected") or {}
    chain = expected.get("chain") or {}
    digest_raw = expected.get("digest")
    version_raw = expected.get("object_version")
    if not for_encode and (digest_raw is None or version_raw is None):
        abort("export: expected digest + object_version required at verify")
    # The v3 corpus carries explicit (possibly empty) bounds override maps on the export surfaces;
    # thread them through bounds_new so a future tightened case takes effect rather than being
    # silently dropped. Absent bounds = the struct default (maximum).
    bounds_raw = expected.get("bounds")
    bounds = None
    if isinstance(bounds_raw, dict):
        # Map the closed bounds Result to the runner's INVALID sentinel.
        built = _run_thunk(lambda: _unwrap(v3.bounds_new(bounds_raw)))
        if built is INVALID:
            abort("export: expected bounds")
        bounds = built
    return v3.ExpectedExport(
        chain=v3.ExpectedChain(
            chain_id=fetch_binary(chain, "chain_id", "export chain"),
            first_sequence=int_field(chain, "first_sequence", "export chain"),
            last_sequence=int_field(chain, "last_sequence", "export chain"),
            row_count=int_field(chain, "row_count", "export chain"),
            previous_hash=b64_field(chain, "previous_hash", "export chain"),
            last_hash=b64_field(chain, "last_hash", "export chain"),
        ),
        # Encode placeholders: the digest is an OUTPUT of encode (asserted in the verdict), and
        # object_version is not an encode input. The encode path never reads either field.
        digest=b64_field(expected, "digest", "export") if digest_raw is not None else bytes(32),
        start_anchor=_build_expected_anchor(
            expected.get("start_anchor") or {}, "export start_anchor"
        ),
        end_anchor=_build_expected_anchor(expected.get("end_anchor") or {}, "export end_anchor"),
        transitions=tuple(
            _build_expected_transition(t, "export transition")
            for t in (expected.get("transitions") or [])
        ),
        object_version=(
            fetch_binary(expected, "object_version", "export") if version_raw is not None else ""
        ),
        bounds=bounds,
    )


# ---- tagged JSON <-> Python conversion ----


def _tagged_to_js(v: Tagged) -> Any:
    if isinstance(v, JNull):
        return None
    if isinstance(v, JBool):
        return v.v
    if isinstance(v, (JInt, JFloat)):
        return v.v
    if isinstance(v, JString):
        return _unwrap(utf8_str(v.v))
    if isinstance(v, JArray):
        return [_tagged_to_js(i) for i in v.v]
    if isinstance(v, JObject):
        return {k: _tagged_to_js(val) for k, val in v.v.items()}
    abort("tagged_to_js: unknown tag")


def _js_to_tagged(value: Any) -> Tagged:
    if value is None:
        return JNull()
    if isinstance(value, bool):
        return JBool(value)
    if isinstance(value, int):
        return JInt(value)
    if isinstance(value, float):
        return JFloat(value)
    if isinstance(value, str):
        return JString(_unwrap(str_utf8(value)))
    if isinstance(value, list):
        return JArray(tuple(_js_to_tagged(i) for i in value))
    if isinstance(value, dict):
        return JObject({k: _js_to_tagged(val) for k, val in value.items()})
    abort("js_to_tagged: unsupported value")


# ---- verdict comparison ----


def compare_verdict(expected: dict[str, Any], actual: Any) -> bool:
    verdict = expected.get("verdict")
    if verdict == "invalid":
        return actual is INVALID
    if verdict == "valid":
        if actual is INVALID:
            return False
        for key, expected_value in expected.items():
            if key == "verdict":
                continue
            # Missing key → mismatch; present-but-None is a legitimate value (e.g. value: null).
            if not isinstance(actual, dict) or key not in actual:
                return False
            actual_value = actual[key]
            if not _compare_field(key, expected_value, actual_value):
                return False
        return True
    return False


def _compare_field(key: str, expected: Any, actual: Any) -> bool:
    if key in ("value", "decoded", "bounds", "thumbprint_raw"):
        return _canonical_json(expected) == _canonical_json(actual)
    # Object.is semantics: value equality for numbers/strings/bools, identity for the rest.
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        # Guard against bool/int confusion (True == 1 in Python): require same type for numbers.
        if isinstance(expected, bool) != isinstance(actual, bool):
            return False
        return expected == actual
    if isinstance(expected, str) and isinstance(actual, str):
        return expected == actual
    return expected is actual


def _canonical_json(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, (bytes, bytearray)):
        return _b64e(bytes(v))
    if isinstance(v, list):
        return "[" + ",".join(_canonical_json(i) for i in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v.keys())
        return "{" + ",".join(f"{json.dumps(k)}:{_canonical_json(v[k])}" for k in keys) + "}"
    return str(v)


# ---- census: input imports equal the declared index; verify-import covers valid cases ----

_VERIFICATION_SURFACES = frozenset(
    {
        "verify_grant",
        "verify_historical_anchor",
        "verify_key_transition",
        "check_envelope",
        "verify_anchored_export",
    }
)


def _collect_case_keys(value: Any, target: set[str]) -> None:
    collect_input_keys(value, target, major=3)


def run_census(index: dict[str, Any], cases: list[dict[str, Any]], verify_import: set[str]) -> None:
    declared = list(index["public_key_fingerprints"])
    declared_sorted = sorted(set(declared))
    if declared != declared_sorted:
        abort("census: index public_key_fingerprints not sorted/unique")
    imported = set(_input_fingerprints)
    declared_set = set(declared)
    extra, missing = sorted(imported - declared_set), sorted(declared_set - imported)
    if extra or missing:
        abort(f"census: imported != declared; extra={extra}; missing={missing}")
    if verify_import - declared_set:
        abort(f"census: undeclared verification imports: {sorted(verify_import - declared_set)}")
    expected_verify: set[str] = set()
    for c in cases:
        if c.get("class") == "valid" and c["surface"] in _VERIFICATION_SURFACES:
            _collect_case_keys(c["input"], expected_verify)
    if len(expected_verify) == 0:
        abort(
            "census: no valid verification-surface keys discovered (corpus lost its verify cases)"
        )
    for fp in expected_verify:
        if fp not in verify_import:
            abort(
                f"census: key {fp} declared by a valid verification case but never imported at the "
                "ES256 verify boundary"
            )


# ---- tamper verbatim-vs-derived audit (corpus integrity) ----


def audit_tampers(cases: list[dict[str, Any]], raws: dict[str, bytes]) -> int:
    """Re-derive every ``tamper`` case's input from its base case + tamper directive and audit it
    against the recorded VERBATIM input. The derived input is the verdict authority (run_all
    dispatches it); the audit checks the corpus guarantees the derivation actually relies on:

    - the base case exists;
    - the tamper is NON-VACUOUS (derived != base: a no-op flip would make the case a silent
      duplicate of its base);
    - the directed difference is present in the recorded verbatim input (the verbatim agrees
      with the derived value at the directed tamper target).

    The recorded verbatim input is otherwise informational: the certified v2 corpus carries one
    tamper case (verify-key-transition-v2-tamper-signature-byte) and the v3 corpus one
    (check-envelope-v3-tamper-grant-signature-byte) whose verbatim input embeds regenerated
    context beyond the directed flip: the generator sometimes re-mints surrounding fields rather
    than pure byte-flipping. Full verbatim==derived equality therefore does NOT hold on the
    certified corpora and is not the contract; the three guarantees above do."""
    by_id = {c["id"]: c for c in cases}
    audited = 0
    for c in cases:
        tamper = c.get("tamper")
        if not tamper:
            continue
        base = by_id.get(tamper["base_case"])
        if base is None:
            abort(f"{c['id']}: tamper base_case {tamper['base_case']} not found")
        derived = apply_tamper(base["input"], tamper, raws)
        if derived == base["input"]:
            abort(f"{c['id']}: tamper is vacuous (derived input equals the base input)")
        # The directed target's derived value must be reflected verbatim (the target field the
        # directive names carries the directed flip in the recorded bytes).
        target = tamper.get("target")
        if target in (None, "input.text", "input.base64url"):
            field = "base64url" if target == "input.base64url" else "text"
            if derived.get(field) == base["input"].get(field):
                abort(f"{c['id']}: tamper target {target} unchanged in the derived input")
            if c["input"].get(field) == base["input"].get(field):
                abort(f"{c['id']}: tamper target {target} unchanged in the verbatim input")
        elif isinstance(target, str) and isinstance(derived.get(target), str):
            if derived[target] == base["input"].get(target):
                abort(f"{c['id']}: tamper target {target} unchanged in the derived input")
            if c["input"].get(target) == base["input"].get(target):
                abort(f"{c['id']}: tamper target {target} unchanged in the verbatim input")
        else:
            m = re.match(r"^(rows|chunks)\[(\d+)\]$", str(target))
            if m is not None:
                key = m.group(1)
                i = int(m.group(2))
                derived_list = derived.get(key)
                verbatim_list = c["input"].get(key)
                base_list = base["input"].get(key)
                if (
                    isinstance(derived_list, list)
                    and isinstance(base_list, list)
                    and i < len(derived_list)
                    and i < len(base_list)
                    and derived_list[i] == base_list[i]
                ):
                    abort(f"{c['id']}: tamper target {target} unchanged in the derived input")
                if (
                    isinstance(verbatim_list, list)
                    and isinstance(base_list, list)
                    and i < len(verbatim_list)
                    and i < len(base_list)
                    and verbatim_list[i] == base_list[i]
                ):
                    abort(f"{c['id']}: tamper target {target} unchanged in the verbatim input")
        audited += 1
    return audited


# ---- main ----


def run_all() -> dict[str, Any]:
    with observe_imports(v3, major=3) as verify_import:
        return _run_all(verify_import)


def _run_all(verify_import: set[str]) -> dict[str, Any]:
    index, cases, raws = load_corpus()
    audit_tampers(cases, raws)
    execution = CorpusRun(CORPUS_DIR, CERTIFIED_INDEX_SHA)
    _input_fingerprints.clear()
    passed = 0
    failed = 0
    failures: list[str] = []
    for c in cases:
        inp = c["input"]
        tamper = c.get("tamper")
        if tamper:
            base = next((b for b in cases if b["id"] == tamper["base_case"]), None)
            if base is None:
                abort(f"{c['id']}: tamper base_case {tamper['base_case']} not found")
            inp = apply_tamper(base["input"], tamper, raws)
        actual = dispatch(c["surface"], inp, raws)
        execution.record(c["id"], computed(c["expected"], actual, INVALID), c["_file"])
        if compare_verdict(c["expected"], actual):
            passed += 1
        else:
            failed += 1
            failures.append(c["id"])
    run_census(index, cases, verify_import)
    execution.finish()
    return {
        "pass": passed,
        "fail": failed,
        "total": len(cases),
        "index": index,
        "cases": cases,
        "failures": failures,
    }


def run_census_standalone() -> None:
    result = run_all()
    index = result["index"]
    total = result["total"]
    passed = result["pass"]
    failed = result["fail"]
    print(
        f"census: ran {total} cases ({passed} agree, {failed} disagree) to populate the verify-import boundary"
    )
    fp_count = len(index["public_key_fingerprints"])
    print(
        f"census: index public_key_fingerprints ({fp_count} keys); imported == declared; verify-import ⊇ expected-verify-keys"
    )
    if failed > 0:
        raise SystemExit(1)
    print("census: PASS (imports equal index; valid verification keys imported)")


def main() -> None:
    result = run_all()
    passed = result["pass"]
    failed = result["fail"]
    total = result["total"]
    index = result["index"]
    print(f"conformance: {passed}/{total} cases agree")
    fp_count = len(index["public_key_fingerprints"])
    print(
        f"census: index public_key_fingerprints ({fp_count} keys); imported == declared; verify-import ⊇ expected-verify-keys"
    )
    if failed > 0:
        print(f"\n{failed} FAILURE(S):", file=sys.stderr)
        for fid in result["failures"]:
            print(f"  - {fid}", file=sys.stderr)
        raise SystemExit(1)
    print("conformance: PASS (all cases agree + census input and import checks)")


if __name__ == "__main__":
    main()
