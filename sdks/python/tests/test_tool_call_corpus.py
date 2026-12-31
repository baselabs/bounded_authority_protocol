"""Pinned independent tool-call corpus acceptance through the public raw-byte API."""

from __future__ import annotations

import functools
import hashlib
import json
from dataclasses import fields
from typing import Any, cast

from bounded_authority_verifier import (
    Bounds,
    Err,
    JArray,
    JBool,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    Ok,
    base64url_decode,
    request_digest_v2,
)
from bounded_authority_verifier import tool_call_artifact as tool
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.json_alg import Tagged
from corpus_support import ROOT as CORPUS_ROOT

ROOT = CORPUS_ROOT / "application-profiles/tool-call-artifact"
INDEX_SHA256 = "962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5"
_DATA_FILES = frozenset({"index.json", "cases.json", "raw-frames.bin"})
_INDEX_KEYS = frozenset(
    {
        "case_count",
        "files",
        "format",
        "profile",
        "revision",
        "source_schema_sha256",
        "valid_count",
    }
)
_CASE_KEYS = frozenset({"id", "context", "bounds", "raw_offset", "raw_bytes", "expected"})
_CONTEXT_KEYS = frozenset(
    {
        "artifact_format",
        "operation",
        "required_capabilities",
        "transit_metadata_keys",
    }
)
_VALID_KEYS = frozenset(
    {
        "verdict",
        "artifact_base64url",
        "artifact_digest_base64url",
        "cast_arguments_typed",
        "dispatch_parameters_typed",
        "grant",
        "proof",
        "request_digest_base64url",
    }
)


def _load() -> tuple[list[dict[str, Any]], bytes]:
    # The only corpus pin is the index digest. Every data file is covered by that pinned index.
    entries = {entry.name for entry in ROOT.iterdir()}
    assert _DATA_FILES <= entries <= _DATA_FILES | {"README.md"}
    assert all(entry.is_file() for entry in ROOT.iterdir())
    index_bytes = (ROOT / "index.json").read_bytes()
    assert hashlib.sha256(index_bytes).hexdigest() == INDEX_SHA256
    # Hash-pinned trusted METADATA can use ordinary JSON. Actual raw frames never enter this decoder.
    index = json.loads(index_bytes)
    assert type(index) is dict and frozenset(index) == _INDEX_KEYS
    assert index["format"] == "bap-tool-call-artifact/1"
    assert index["profile"] == "io.bounded-authority/mcp-tool-call"
    assert index["revision"] == "2026-07-28"
    assert type(index["source_schema_sha256"]) is str
    assert len(index["source_schema_sha256"]) == 64
    assert type(index["case_count"]) is int and index["case_count"] == 745
    assert type(index["valid_count"]) is int and index["valid_count"] == 111
    assert type(index["files"]) is list and len(index["files"]) == 2
    files: dict[str, bytes] = {}
    for description in index["files"]:
        assert type(description) is dict
        assert frozenset(description) == {"bytes", "path", "sha256"}
        name = description["path"]
        assert type(name) is str and name in {"cases.json", "raw-frames.bin"}
        assert name not in files
        content = (ROOT / name).read_bytes()
        assert type(description["bytes"]) is int and len(content) == description["bytes"]
        assert hashlib.sha256(content).hexdigest() == description["sha256"]
        files[name] = content
    assert frozenset(files) == {"cases.json", "raw-frames.bin"}
    wrapper = json.loads(files["cases.json"])
    assert type(wrapper) is dict and frozenset(wrapper) == {"cases"}
    cases = wrapper["cases"]
    assert type(cases) is list and len(cases) == index["case_count"]
    return cast(list[dict[str, Any]], cases), files["raw-frames.bin"]


def _expected_tagged(value: Any) -> Tagged:
    """Restore explicit expected native tags; do not derive expectations by JCS round-trip."""
    assert type(value) is list and len(value) in (1, 2)
    tag = value[0]
    assert type(tag) is str
    if tag == "null":
        assert len(value) == 1
        return JNull()
    assert len(value) == 2
    member = value[1]
    if tag == "boolean":
        assert type(member) is bool
        return JBool(member)
    if tag == "integer":
        assert type(member) is int
        return JInt(member)
    if tag == "float":
        assert type(member) in (int, float)
        return JFloat(float(member))
    if tag == "string":
        assert type(member) is str
        return JString(member.encode("utf-8"))
    if tag == "array":
        assert type(member) is list
        return JArray(tuple(_expected_tagged(child) for child in member))
    assert tag == "object" and type(member) is dict
    assert all(type(key) is str for key in member)
    return JObject({key: _expected_tagged(child) for key, child in member.items()})


@functools.lru_cache(maxsize=1)
def test_independent_tool_call_corpus_every_raw_slice() -> None:
    cases, raw_frames = _load()
    seen: set[str] = set()
    next_offset = 0
    valid = invalid = 0
    for case in cases:
        assert type(case) is dict and frozenset(case) == _CASE_KEYS
        identity = case["id"]
        assert type(identity) is str and identity and identity not in seen
        seen.add(identity)
        assert type(case["context"]) is dict
        assert frozenset(case["context"]) == _CONTEXT_KEYS
        assert type(case["bounds"]) is dict
        offset, width = case["raw_offset"], case["raw_bytes"]
        assert type(offset) is int and type(width) is int
        assert offset == next_offset and width >= 0 and offset + width <= len(raw_frames), identity
        received = raw_frames[offset : offset + width]
        assert len(received) == width
        next_offset += width
        # No decoding, Unicode repair, duplicate collapse, JCS, or JSON re-encoding of received bytes.
        ctx = tool.ToolCallContext(**case["context"])
        bounds = Bounds(case["bounds"])
        result = tool.prepare_tool_call(received, ctx, bounds)
        expected = case["expected"]
        assert type(expected) is dict
        if expected["verdict"] == "invalid":
            invalid += 1
            assert frozenset(expected) == {"verdict"}, identity
            assert isinstance(result, Err), identity
            assert str(result.error) == "invalid", identity
            assert not hasattr(result, "value"), identity
            continue
        valid += 1
        assert expected["verdict"] == "valid" and frozenset(expected) == _VALID_KEYS, identity
        assert isinstance(result, Ok), identity
        prepared = result.value
        assert prepared.artifact == _unwrap(
            base64url_decode(expected["artifact_base64url"].encode())
        ), identity
        assert prepared.artifact_digest == _unwrap(
            base64url_decode(expected["artifact_digest_base64url"].encode())
        ), identity
        assert len(prepared.artifact_digest) == 32, identity
        assert prepared.artifact_format == ctx.artifact_format, identity
        assert prepared.operation == ctx.operation, identity
        assert prepared.cast_arguments == _expected_tagged(expected["cast_arguments_typed"]), (
            identity
        )
        assert prepared.dispatch_parameters == _expected_tagged(
            expected["dispatch_parameters_typed"]
        ), identity
        assert "_meta" not in prepared.dispatch_parameters.v, identity
        # Keep credential values out of assertion diagnostics. They remain unverified raw carriage.
        credentials_match = prepared.credentials.grant == expected["grant"].encode(
            "utf-8"
        ) and prepared.credentials.proof == expected["proof"].encode("utf-8")
        assert credentials_match, identity
        assert {field.name for field in fields(prepared.credentials)} == {"grant", "proof"}, (
            identity
        )
        assert {field.name for field in fields(prepared)} == {
            "artifact",
            "artifact_digest",
            "artifact_format",
            "operation",
            "cast_arguments",
            "credentials",
            "dispatch_parameters",
            "verification",
        }, identity
        assert prepared.verification == "not_evaluated", identity
        assert repr(prepared) == "PreparedToolCall(redacted)", identity
        assert repr(prepared.credentials) == "ToolCallCredentials(redacted)", identity
        assert all(
            not hasattr(prepared, name)
            for name in (
                "authorization",
                "allowed",
                "authorized",
                "decision",
                "trust",
            )
        ), identity
        # Additional exact independent binding expectation, using the existing public request owner.
        assert _unwrap(request_digest_v2(prepared.operation, prepared.cast_arguments, bounds)) == (
            _unwrap(base64url_decode(expected["request_digest_base64url"].encode()))
        ), identity
    assert next_offset == len(raw_frames)
    assert len(seen) == 745 and valid == 111 and invalid == 634
