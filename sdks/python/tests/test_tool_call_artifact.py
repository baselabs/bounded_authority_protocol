"""Tool-call preparation using real hashes and ephemeral signed artifact arrivals."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from dataclasses import fields, replace
from typing import Any

import pytest

from bounded_authority_verifier import (
    Bounds,
    Err,
    JFloat,
    JInt,
    JObject,
    base64url_decode,
    base64url_encode,
    json_decode,
    v2,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier import tool_call_artifact as tool
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import unwrap
from test_recovery_fingerprint import make_arrival, renew

CARRIER = "io.bounded-authority/capability-authorization"
REVISION = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
CLIENT = "io.modelcontextprotocol/clientInfo"
LEVEL = "io.modelcontextprotocol/logLevel"
FORMAT = "io.bounded-authority/mcp-tool-call"


def context(**changes: Any) -> Any:
    values = {
        "artifact_format": FORMAT,
        "operation": "process",
        "required_capabilities": (),
        "transit_metadata_keys": (),
    }
    values.update(changes)
    return tool.ToolCallContext(**values)


def frame(arrival: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "process",
            "arguments": {"amount": 3.0},
            "_meta": {
                CARRIER: {
                    "grant": arrival.grant.decode("ascii"),
                    "proof": arrival.wire.decode("ascii"),
                },
                REVISION: "2026-07-28",
                CAPABILITIES: {},
            },
        },
    }


def raw(value: Any, *, escaped: bool = False) -> bytes:
    # This encodes test INPUT; the binding must use its own hostile-input decoder.
    return json.dumps(value, ensure_ascii=escaped, allow_nan=False, separators=(",", ":")).encode(
        "utf-8"
    )


def closed(result: Any) -> None:
    assert isinstance(result, Err)
    assert str(result.error) == "invalid"
    assert not hasattr(result, "value")


def prepare(value: dict[str, Any], ctx: Any = None, bounds: Any = None) -> Any:
    return tool.prepare_tool_call(raw(value), context() if ctx is None else ctx, bounds)


def traced(raw_frame: bytes, ctx: Any = None, bounds: Any = None) -> tuple[Any, int]:
    # Observe the real native hash constructor. No replacement hash or function injection.
    calls = 0

    def observe(_frame: Any, event: str, arg: Any) -> None:
        nonlocal calls
        if event == "c_call" and arg is hashlib.sha256:
            calls += 1

    previous = sys.getprofile()
    try:
        sys.setprofile(observe)
        result = tool.prepare_tool_call(raw_frame, context() if ctx is None else ctx, bounds)
    finally:
        sys.setprofile(previous)
    return result, calls


def test_real_sender_receiver_preparation_and_signed_verification() -> None:
    arrival = make_arrival()
    request = frame(arrival)
    sender = unwrap(prepare(request))
    assert sender.artifact == b'{"arguments":{"amount":3},"name":"process"}'
    assert sender.cast_arguments == JObject({"amount": JInt(3)})
    assert sender.dispatch_parameters == _unwrap(json_decode(sender.artifact))
    assert sender.artifact_digest == unwrap(artifact.artifact_digest(sender.artifact))
    changes = {
        "cast_arguments": sender.cast_arguments,
        "artifact_digest": sender.artifact_digest,
        "artifact_format": sender.artifact_format,
    }
    signed = renew(arrival, proof_changes=changes, expected_changes=changes)
    request["params"]["_meta"][CARRIER]["proof"] = signed.wire.decode("ascii")
    sent = raw(request)
    reader, writer = os.pipe()
    try:
        assert os.write(writer, sent) == len(sent)
        os.close(writer)
        writer = -1
        received = bytearray()
        while chunk := os.read(reader, 4096):
            received.extend(chunk)
    finally:
        os.close(reader)
        if writer != -1:
            os.close(writer)
    assert bytes(received) == sent
    receiver = unwrap(tool.prepare_tool_call(bytes(received), context()))
    facts = unwrap(
        artifact.check_envelope(
            receiver.credentials.grant,
            receiver.credentials.proof,
            replace(
                signed.expected,
                cast_arguments=receiver.cast_arguments,
                artifact_digest=receiver.artifact_digest,
                artifact_format=receiver.artifact_format,
                operation=receiver.operation,
            ),
        )
    )
    assert receiver.artifact == sender.artifact
    assert facts.artifact_digest == receiver.artifact_digest
    assert "_meta" not in receiver.dispatch_parameters.v
    assert {field.name for field in fields(receiver)} == {
        "artifact",
        "artifact_digest",
        "artifact_format",
        "operation",
        "cast_arguments",
        "credentials",
        "dispatch_parameters",
        "verification",
    }
    assert {field.name for field in fields(context())} == {
        "artifact_format",
        "operation",
        "required_capabilities",
        "transit_metadata_keys",
    }
    assert receiver.verification == "not_evaluated"
    assert repr(receiver) == "PreparedToolCall(redacted)"
    assert repr(receiver.credentials) == "ToolCallCredentials(redacted)"
    assert not hasattr(receiver, "authorization")


def test_canonical_projection_and_float_selector_tags() -> None:
    request = frame(make_arrival())
    artifacts = []
    for number in (b"3", b"3.0", b"3e0"):
        encoded = raw(request).replace(b'"amount":3.0', b'"amount":' + number)
        prepared = unwrap(tool.prepare_tool_call(encoded, context()))
        artifacts.append(prepared.artifact)
        assert prepared.cast_arguments == JObject({"amount": JInt(3)})
        selector = _unwrap(
            v2.parse_selector(_unwrap(json_decode(b'{"kind":"lte","path":["amount"],"value":4.0}')))
        )
        assert not _unwrap(v2.selector_matches(selector, prepared.cast_arguments))
    assert len(set(artifacts)) == 1
    request["params"]["arguments"]["amount"] = 3.5
    prepared = unwrap(prepare(request))
    assert prepared.cast_arguments == JObject({"amount": JFloat(3.5)})
    assert _unwrap(v2.selector_matches(selector, prepared.cast_arguments))


def test_only_top_metadata_is_removed_and_round_inputs_are_covered() -> None:
    request = frame(make_arrival())
    request["params"]["arguments"]["_meta"] = {"ordinary": "covered"}
    baseline = unwrap(prepare(request))
    assert "_meta" in baseline.cast_arguments.v
    for field, value in (("requestState", "round"), ("inputResponses", {"r": {"roots": []}})):
        changed = copy.deepcopy(request)
        changed["params"][field] = value
        prepared = unwrap(prepare(changed))
        assert prepared.artifact != baseline.artifact
        assert prepared.artifact_digest != baseline.artifact_digest
        assert prepared.cast_arguments == baseline.cast_arguments
        assert unwrap(prepare(changed)).artifact == prepared.artifact
    del request["params"]["arguments"]
    omitted = unwrap(prepare(request))
    assert "arguments" not in omitted.dispatch_parameters.v
    assert omitted.cast_arguments == JObject({})
    request["params"]["arguments"] = {}
    assert unwrap(prepare(request)).artifact != omitted.artifact


def test_metadata_exclusion_preserves_actual_credentials_without_verifying_them() -> None:
    arrival = make_arrival()
    request = frame(arrival)
    baseline = unwrap(prepare(request))
    changed = renew(arrival, proof_changes={"proof_id": "another-proof"})
    request["params"]["_meta"][CARRIER]["proof"] = changed.wire.decode("ascii")
    request["params"]["_meta"].update(
        {"progressToken": 3.0, LEVEL: "debug", "com.example/trace": {"span": None}}
    )
    ctx = context(transit_metadata_keys=("com.example/trace",))
    result = unwrap(prepare(request, ctx))
    assert result.artifact == baseline.artifact
    assert result.artifact_digest == baseline.artifact_digest
    assert result.credentials.proof == changed.wire
    assert "_meta" not in result.dispatch_parameters.v
    # Preparation did not silently claim that the old signed artifact matches this construction.
    closed(
        artifact.check_envelope(
            result.credentials.grant,
            result.credentials.proof,
            replace(
                arrival.expected,
                artifact_digest=result.artifact_digest,
                artifact_format=FORMAT,
                cast_arguments=result.cast_arguments,
            ),
        )
    )


@pytest.mark.parametrize(
    "key",
    [
        "name",
        "arguments",
        "projection",
        "format",
        "artifact_format",
        "authority",
        "skip-check",
        "progressToken",
        CARRIER,
        "io.bounded-authority/trace",
        "dev.mcp/trace",
        "org.modelcontextprotocol.api/trace",
        "com.mcp.tools/trace",
        "1bad.example/x",
        "com.-bad/x",
        "com.bad-/x",
        "com..example/x",
        "com.example/_x",
        "com.example/x_",
        "com.example/a/b",
    ],
)
def test_transit_context_refuses_exact_overrides_fixed_reserved_and_bad_keys(key: str) -> None:
    request = frame(make_arrival())
    result, hashes = traced(raw(request), context(transit_metadata_keys=(key,)))
    closed(result)
    assert hashes == 0


@pytest.mark.parametrize(
    "key",
    [
        "com.example.mcp/trace",
        "mcp.example/trace",
        "modelcontextprotocol.example/trace",
        "com.mcpish/trace",
        "mcp/trace",
        "com.ex-ample2/a-b_c.d9",
        "com.example/",
        "trace",
        "a/b",
        "io.bounded-authority-tools/trace",
    ],
)
def test_transit_prefix_boundaries_and_no_substring_override_ban(key: str) -> None:
    request = frame(make_arrival())
    request["params"]["_meta"][key] = {"arbitrary": [None, False, 1.5]}
    prepared = unwrap(prepare(request, context(transit_metadata_keys=(key,))))
    assert "_meta" not in prepared.dispatch_parameters.v


def test_custom_capability_terminals_use_presence_including_false_and_null() -> None:
    request = frame(make_arrival())
    ctx = context(required_capabilities=(("custom", "declared"),))
    for value in (None, False, 0, "", [], {}):
        request["params"]["_meta"][CAPABILITIES] = {"custom": {"declared": value}}
        unwrap(prepare(request, ctx))
    for caps in ({}, {"custom": None}, {"custom": {}}):
        request["params"]["_meta"][CAPABILITIES] = caps
        result, hashes = traced(raw(request), ctx)
        closed(result)
        assert hashes == 0
    # Presence cannot bypass a known schema declaration's independently constrained shape.
    request["params"]["_meta"][CAPABILITIES] = {"sampling": {"tools": None}}
    closed(prepare(request, context(required_capabilities=(("sampling", "tools"),))))


def embed(request: dict[str, Any], definition: str, value: Any) -> None:
    """Reach each pinned definition through the public raw-frame preparation boundary."""
    params = request["params"]
    meta = params["_meta"]
    text = {"type": "text", "text": ""}
    message = {"role": "assistant", "model": "", "content": text}
    resource = {"type": "resource", "resource": {"uri": "", "text": ""}}
    result = {"type": "tool_result", "toolUseId": "", "content": []}
    if definition == "CallToolRequestParams":
        params.update(value)
    elif definition == "RequestMetaObject":
        meta.update(value)
    elif definition == "ClientCapabilities":
        meta[CAPABILITIES] = value
    elif definition == "InputResponses":
        params["inputResponses"] = value
    elif definition in ("InputResponse", "CreateMessageResult", "ListRootsResult", "ElicitResult"):
        params["inputResponses"] = {"r": value}
    elif definition in ("JSONObject", "JSONValue"):
        meta[CAPABILITIES] = {
            "sampling": {"tools": value if definition == "JSONObject" else {"value": value}}
        }
    elif definition == "Implementation":
        meta[CLIENT] = value
    elif definition == "Icon":
        meta[CLIENT] = {"name": "", "version": "", "icons": [value]}
    elif definition == "LoggingLevel":
        meta[LEVEL] = value
    elif definition == "ProgressToken":
        meta["progressToken"] = value
    else:
        if definition == "Role":
            message["role"] = value
        elif definition == "Root":
            params["inputResponses"] = {"r": {"roots": [value]}}
            return
        elif definition == "MetaObject":
            text["_meta"] = value
        elif definition == "Annotations":
            text["annotations"] = value
        elif definition == "SamplingMessageContentBlock":
            message["content"] = [value]
        elif definition in (
            "TextContent",
            "ImageContent",
            "AudioContent",
            "ToolUseContent",
            "ToolResultContent",
        ):
            message["content"] = value
        elif definition in ("ContentBlock", "ResourceLink", "EmbeddedResource"):
            result["content"] = [value]
            message["content"] = result
        elif definition in ("TextResourceContents", "BlobResourceContents"):
            resource["resource"] = value
            result["content"] = [resource]
            message["content"] = result
        else:
            raise AssertionError(definition)
        params["inputResponses"] = {"r": message}


SCHEMA_CASES = [
    ("CallToolRequestParams", {"requestState": ""}, {"requestState": None}),
    ("RequestMetaObject", {"progressToken": 1.0}, {"progressToken": True}),
    (
        "ClientCapabilities",
        {"unknown": None, "roots": {"extra": 1.5}},
        {"experimental": {"vendor": None}},
    ),
    ("InputResponses", {"": {"roots": []}}, {"r": None}),
    ("InputResponse", {"roots": [], "action": "accept"}, {}),
    (
        "CreateMessageResult",
        {"role": "user", "model": "", "content": [], "stopReason": "custom"},
        {"role": "user", "model": "", "content": {"type": "resource_link", "name": "", "uri": ""}},
    ),
    ("ListRootsResult", {"roots": [], "unknown": None}, {"roots": None}),
    (
        "ElicitResult",
        {"action": "accept", "content": {"i": 1.0, "s": []}},
        {"action": "accept", "content": {"i": 1.5}},
    ),
    ("JSONObject", {"nested": [True, 1.0, {"x": []}]}, {"nested": [None]}),
    ("JSONValue", [1.0, False, {"text": ""}], [1.5]),
    (
        "Implementation",
        {"name": "", "version": "", "description": "", "title": ""},
        {"name": "", "version": "", "description": 1},
    ),
    ("Icon", {"src": "", "sizes": ["not-a-size"], "theme": "dark"}, {"src": "", "theme": "gray"}),
    ("LoggingLevel", "notice", "NOTICE"),
    ("ProgressToken", -0.0, True),
    (
        "MetaObject",
        {"com.example/": None, "io.modelcontextprotocol/official": 1.5},
        {"com.example/_bad": 0},
    ),
    ("TextContent", {"type": "text", "text": "", "unknown": None}, {"type": "text", "text": 0}),
    (
        "ImageContent",
        {"type": "image", "data": "annotation-only", "mimeType": ""},
        {"type": "image", "data": "", "mimeType": None},
    ),
    (
        "AudioContent",
        {"type": "audio", "data": "", "mimeType": "custom"},
        {"type": "audio", "data": False, "mimeType": ""},
    ),
    (
        "ToolUseContent",
        {"type": "tool_use", "id": "", "name": "", "input": {"v": [None, 1.5]}},
        {"type": "tool_use", "id": "", "name": "", "input": None},
    ),
    (
        "ToolResultContent",
        {
            "type": "tool_result",
            "toolUseId": "",
            "content": [],
            "isError": False,
            "structuredContent": None,
        },
        {"type": "tool_result", "toolUseId": "", "content": [], "isError": 3},
    ),
    (
        "SamplingMessageContentBlock",
        {"type": "text", "text": ""},
        {"type": "resource_link", "name": "", "uri": ""},
    ),
    ("Role", "assistant", "system"),
    ("Root", {"uri": "file://", "unknown": None}, {"uri": "https://example.test/"}),
    (
        "Annotations",
        {"audience": ["user", "user"], "priority": 0.5, "lastModified": "received"},
        {"priority": True},
    ),
    (
        "ContentBlock",
        {"type": "resource_link", "name": "", "uri": ""},
        {"type": "tool_use", "id": "", "name": "", "input": {}},
    ),
    (
        "ResourceLink",
        {
            "type": "resource_link",
            "name": "",
            "uri": "",
            "size": -1.0,
            "description": "",
            "title": "",
        },
        {"type": "resource_link", "name": "", "uri": "", "title": False},
    ),
    (
        "EmbeddedResource",
        {"type": "resource", "resource": {"uri": "", "text": "", "blob": ""}},
        {"type": "resource", "resource": {"uri": ""}},
    ),
    ("TextResourceContents", {"uri": "", "text": "", "unknown": None}, {"uri": "", "text": None}),
    ("BlobResourceContents", {"uri": "", "blob": "", "unknown": None}, {"uri": "", "blob": False}),
]


@pytest.mark.parametrize("definition,valid,invalid", SCHEMA_CASES, ids=[c[0] for c in SCHEMA_CASES])
def test_all_pinned_definitions_via_raw_public_boundary(
    definition: str, valid: Any, invalid: Any
) -> None:
    arrival = make_arrival()
    request = frame(arrival)
    embed(request, definition, valid)
    unwrap(prepare(request))
    request = frame(arrival)
    embed(request, definition, invalid)
    closed(prepare(request))


def test_open_schema_maps_and_anyof_preserve_values() -> None:
    request = frame(make_arrival())
    request["params"]["_meta"][CAPABILITIES] = {
        "custom": [None, 1.5],
        "sampling": {"custom": None},
        "extensions": {"io.modelcontextprotocol/oauth-client-credentials": {"v": 1.0}},
        "experimental": {"unprefixed": {"v": True}},
    }
    request["params"]["inputResponses"] = {
        "r": {
            "role": "user",
            "model": "",
            "content": {
                "type": "tool_result",
                "toolUseId": "",
                "content": [],
                "structuredContent": 1.5,
            },
        }
    }
    result = unwrap(prepare(request))
    content = result.dispatch_parameters.v["inputResponses"].v["r"].v["content"]
    assert content.v["structuredContent"] == JFloat(1.5)
    assert "isError" not in content.v
    for caps in (
        {"experimental": {"v": {"x": None}}},
        {"extensions": {"unprefixed": {}}},
        {"elicitation": {"form": {"x": 1.5}}},
    ):
        request["params"]["_meta"][CAPABILITIES] = caps
        closed(prepare(request))


@pytest.mark.parametrize("number", [b"1.0", b"1e0", b"-0.0"])
def test_schema_math_integer_is_distinct_from_lexical_rpc_integer(number: bytes) -> None:
    request = frame(make_arrival())
    request["params"]["_meta"]["progressToken"] = "TOKEN"
    encoded = raw(request).replace(b'"TOKEN"', number)
    unwrap(tool.prepare_tool_call(encoded, context()))
    closed(tool.prepare_tool_call(encoded.replace(b'"id":1,', b'"id":' + number + b","), context()))


def test_noncharacters_in_whole_frame_before_real_hashing() -> None:
    request = frame(make_arrival())
    positive, hashes = traced(raw(request))
    unwrap(positive)
    assert hashes > 0  # Known-positive observation control on the actual native constructor.
    points = list(range(0xFDD0, 0xFDF0)) + [
        (plane << 16) | suffix for plane in range(17) for suffix in (0xFFFE, 0xFFFF)
    ]
    ctx = context(transit_metadata_keys=("com.example/trace",))
    for point in points:
        character = chr(point)
        for escaped in (False, True):
            for where in (
                "argument-value",
                "argument-key",
                "excluded-meta-value",
                "excluded-meta-key",
            ):
                candidate = copy.deepcopy(request)
                if where == "argument-value":
                    candidate["params"]["arguments"]["value"] = character
                elif where == "argument-key":
                    candidate["params"]["arguments"][character] = 0
                elif where == "excluded-meta-value":
                    candidate["params"]["_meta"]["com.example/trace"] = character
                else:
                    # Unknown meta is also refused; raw-frame noncharacter scanning must still precede hash.
                    candidate["params"]["_meta"][character] = 0
                result, count = traced(raw(candidate, escaped=escaped), ctx)
                closed(result)
                assert count == 0


def test_hostile_raw_decoder_cases_fail_before_real_hashing() -> None:
    baseline = raw(frame(make_arrival()))
    cases = [
        baseline.replace(b'"id":1,', b'"id":1,"id":2,'),
        baseline.replace(b'"id":1,', b'"id":1,"\\u0069d":2,'),
        baseline.replace(b'"amount":3.0', b'"amount":"\\ud800"'),
        baseline.replace(b'"amount":3.0', b'"amount":"\xff"'),
        baseline.replace(b'"amount":3.0', b'"amount":9007199254740992'),
        baseline.replace(b'"amount":3.0', b'"amount":-9007199254740992'),
        baseline.replace(b'"amount":3.0', b'"amount":NaN'),
        baseline.replace(b'"amount":3.0', b'"amount":Infinity'),
        baseline + b" false",
    ]
    for encoded in cases:
        result, hashes = traced(encoded)
        closed(result)
        assert hashes == 0


def test_closed_binding_shapes_revision_context_and_tightened_bounds() -> None:
    request = frame(make_arrival())
    controls = []
    for key, value in (
        ("jsonrpc", "1.0"),
        ("method", "other"),
        ("id", None),
        ("id", False),
        ("params", None),
        ("extra", 0),
    ):
        changed = copy.deepcopy(request)
        changed[key] = value
        controls.append(changed)
    notification = copy.deepcopy(request)
    del notification["id"]
    controls.extend((notification, [request]))
    for value in controls:
        closed(tool.prepare_tool_call(raw(value), context()))
    for key, value in (
        ("arguments", None),
        ("name", "other"),
        ("requestState", None),
        ("extra", 0),
    ):
        changed = copy.deepcopy(request)
        changed["params"][key] = value
        closed(prepare(changed))
    for field in (CARRIER, REVISION, CAPABILITIES):
        changed = copy.deepcopy(request)
        del changed["params"]["_meta"][field]
        closed(prepare(changed))
    for field, value in (
        (REVISION, "other"),
        (CAPABILITIES, None),
        (CARRIER, {"grant": ""}),
        ("arguments", {}),
        ("skip-check", True),
        ("unlisted", None),
    ):
        changed = copy.deepcopy(request)
        changed["params"]["_meta"][field] = value
        result, hashes = traced(raw(changed))
        closed(result)
        assert hashes == 0
    for ctx in (
        context(artifact_format="unknown"),
        context(operation="other"),
        context(required_capabilities=((),)),
        context(transit_metadata_keys=("x",) * 17),
    ):
        closed(prepare(request, ctx))
    # Every limit uses actual finite input and the current SDK Bounds owner.
    encoded = raw(request)
    format_width = len(FORMAT.encode("utf-8"))
    exact, hashes = traced(encoded, bounds=Bounds({"operation_bytes": format_width}))
    unwrap(exact)
    assert hashes > 0
    below, hashes = traced(encoded, bounds=Bounds({"operation_bytes": format_width - 1}))
    closed(below)
    assert hashes == 0
    unwrap(tool.prepare_tool_call(encoded, context(), Bounds({"json_bytes": len(encoded)})))
    closed(tool.prepare_tool_call(encoded, context(), Bounds({"json_bytes": len(encoded) - 1})))
    prepared = unwrap(prepare(request))
    for limit in ("jcs_bytes", "artifact_bytes"):
        # State makes the actual artifact wider than typed request material, isolating this guard.
        noargs = copy.deepcopy(request)
        del noargs["params"]["arguments"]
        noargs["params"]["requestState"] = "x" * 100
        width = len(unwrap(prepare(noargs)).artifact)
        unwrap(prepare(noargs, bounds=Bounds({limit: width})))
        closed(prepare(noargs, bounds=Bounds({limit: width - 1})))
    assert prepared.verification == "not_evaluated"


def test_request_state_real_string_maximum_and_typed_projection_preflight() -> None:
    request = frame(make_arrival())
    request["params"]["requestState"] = "x" * 8192
    unwrap(prepare(request))
    request["params"]["requestState"] += "x"
    closed(prepare(request))
    request = frame(make_arrival())
    request["params"]["arguments"] = {"a": {"b": {}}}
    # Raw frame depth fits this ceiling, but typed projection introduces additional containers.
    result, hashes = traced(raw(request), bounds=Bounds({"depth": 6}))
    closed(result)
    assert hashes == 0


def test_native_closed_context_and_raw_types() -> None:
    request = frame(make_arrival())
    encoded = raw(request)
    for value in (None, "text", bytearray(encoded), list(encoded)):
        closed(tool.prepare_tool_call(value, context()))
    for changes in (
        {"artifact_format": b"bytes"},
        {"operation": None},
        {"required_capabilities": ({},)},
        {"required_capabilities": ((False,),)},
        {"transit_metadata_keys": (False,)},
    ):
        closed(tool.prepare_tool_call(encoded, context(**changes)))
    extra = context()
    object.__setattr__(extra, "protocol_revision", "2026-07-28")
    closed(tool.prepare_tool_call(encoded, extra))

    class ContextSubclass(tool.ToolCallContext):
        pass

    subclass = ContextSubclass(FORMAT, "process", (), ())
    closed(tool.prepare_tool_call(encoded, subclass))


def padded_compact(compact: bytes, key: Any, width: int) -> bytes:
    """Real signed JSON with finite trailing whitespace; no stand-in compact strings."""
    header, payload, _signature = compact.split(b".")
    protected = _unwrap(base64url_decode(header))
    claims = _unwrap(base64url_decode(payload))
    for hp in range(6):
        h = _unwrap(base64url_encode(protected + b" " * hp))
        # Calculate candidate dimensions, then allocate and sign the actual finite bytes once.
        for pp in range(width + 1):
            payload_width = ((len(claims) + pp) * 8 + 5) // 6
            if len(h) + 1 + payload_width + 1 + 86 == width:
                p = _unwrap(base64url_encode(claims + b" " * pp))
                signing = h + b"." + p
                signature = key.sign(signing)
                result = signing + b"." + _unwrap(base64url_encode(signature))
                assert len(result) == width
                return result
    raise AssertionError("no actual compact padding dimensions found")


@pytest.mark.parametrize("field", ["grant", "proof"])
def test_real_signed_carried_compacts_maximum_and_plus_one(field: str) -> None:
    for width in (8192, 8193):
        arrival = make_arrival()
        if field == "grant":
            grant = padded_compact(arrival.grant, arrival.issuer_key, width)
            arrival = renew(arrival, grant=grant)
        else:
            proof = padded_compact(arrival.wire, arrival.holder_key, width)
            unwrap(artifact.check_envelope(arrival.grant, proof, arrival.expected))
            arrival = replace(arrival, wire=proof)
        candidate = frame(arrival)
        actual = candidate["params"]["_meta"][CARRIER][field].encode("ascii")
        assert len(actual) == width
        result = prepare(candidate)
        if width == 8192:
            unwrap(result)
        else:
            closed(result)
