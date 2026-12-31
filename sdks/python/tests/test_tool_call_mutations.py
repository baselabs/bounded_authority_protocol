"""Source-isolated tool-call guard mutations, with actual public preparation and hashing."""

from __future__ import annotations

import copy
import functools
import hashlib
import importlib.util
import sys
import types
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, Err, Ok, _inputs, v2
from bounded_authority_verifier import _tool_call_schema as schema
from bounded_authority_verifier import tool_call_artifact as tool
from test_detached_artifact import unwrap
from test_recovery_fingerprint import make_arrival
from test_tool_call_artifact import (
    CAPABILITIES,
    CARRIER,
    FORMAT,
    LEVEL,
    REVISION,
    context,
    frame,
    raw,
)
from test_tool_call_corpus import _load
from test_tool_call_corpus import (
    test_independent_tool_call_corpus_every_raw_slice as check_known_answers,
)

MUTATIONS = [
    (
        "context_record",
        "inputs",
        "                if not init_names <= stored <= {f.name for f in fields(annotation)}:",
        "                if False:",
    ),
    (
        "context_format",
        "binding",
        "    if context.artifact_format not in _FORMAT_REVISIONS:",
        "    if False:",
    ),
    (
        "capability_count",
        "binding",
        '    if len(context.required_capabilities) > _unwrap(bounds_resolve(bounds, "array_items")):',
        "    if False:",
    ),
    (
        "capability_path",
        "binding",
        '        if not 1 <= len(path) <= _unwrap(bounds_resolve(bounds, "path_segments")):',
        "        if False:",
    ),
    (
        "transit_count",
        "binding",
        '    if len(context.transit_metadata_keys) > min(16, _unwrap(bounds_resolve(bounds, "array_items"))):',
        "    if False:",
    ),
    (
        "transit_fixed",
        "binding",
        "        if key in _FIXED_META or key in _OVERRIDE_NAMES:",
        "        if key in _OVERRIDE_NAMES:",
    ),
    (
        "transit_override",
        "binding",
        "        if key in _FIXED_META or key in _OVERRIDE_NAMES:",
        "        if key in _FIXED_META:",
    ),
    (
        "transit_authority",
        "binding",
        '        if prefix == ("io", "bounded-authority"):',
        "        if False:",
    ),
    (
        "transit_mcp_second_label",
        "binding",
        '        if len(prefix) >= 2 and prefix[1] in ("mcp", "modelcontextprotocol"):',
        "        if False:",
    ),
    ("ijson_scan", "binding", "        _scan_ijson(decoded)", "        pass"),
    (
        "ijson_noncharacter_range",
        "binding",
        "    return 0xFDD0 <= point <= 0xFDEF or point & 0xFFFF in (0xFFFE, 0xFFFF)",
        "    return point & 0xFFFF in (0xFFFE, 0xFFFF)",
    ),
    (
        "ijson_plane_end",
        "binding",
        "    return 0xFDD0 <= point <= 0xFDEF or point & 0xFFFF in (0xFFFE, 0xFFFF)",
        "    return 0xFDD0 <= point <= 0xFDEF",
    ),
    ("frame_closed", "binding", "        if frozenset(frame) != _FRAME:", "        if False:"),
    (
        "frame_literals",
        "binding",
        '        if _string(frame["jsonrpc"]) != b"2.0" or _string(frame["method"]) != b"tools/call":',
        "        if False:",
    ),
    (
        "rpc_float_id",
        "binding",
        '        if not isinstance(frame["id"], (JString, JInt)):',
        "        if False:",
    ),
    (
        "params_closed",
        "binding",
        '        if not {"_meta", "name"} <= params.v.keys() or not params.v.keys() <= _PARAMS:',
        '        if not {"_meta", "name"} <= params.v.keys():',
    ),
    (
        "metadata_closed",
        "binding",
        "        if not metadata.v.keys() <= _FIXED_META | transit:",
        "        if False:",
    ),
    ("schema_validation", "binding", "        schema.validate_params(params)", "        pass"),
    (
        "operation_binding",
        "binding",
        "        if operation != context.operation:",
        "        if False:",
    ),
    (
        "revision_binding",
        "binding",
        "        if _string(metadata.v[_REVISION]) != _FORMAT_REVISIONS[context.artifact_format]:",
        "        if False:",
    ),
    (
        "carrier_closed",
        "binding",
        '    if frozenset(members) != frozenset({"grant", "proof"}):',
        "    if False:",
    ),
    ("grant_scan", "binding", "    _scan_compact(grant, bounds)", "    pass"),
    ("proof_scan", "binding", "    _scan_compact(proof, bounds)", "    pass"),
    (
        "capability_presence",
        "binding",
        "        _required_capabilities(_object(metadata.v[_CAPABILITIES]), context.required_capabilities)",
        "        pass",
    ),
    (
        "capability_false_null",
        "binding",
        "            current = current.v[key]",
        '            current = current.v[key]\n            if not isinstance(current, JObject):\n                _fail("incorrect truthy capability terminal")',
    ),
    (
        "metadata_in_artifact",
        "binding",
        '        dispatch = JObject({key: value for key, value in params.v.items() if key != "_meta"})',
        "        dispatch = params",
    ),
    (
        "drop_round_inputs",
        "binding",
        '        dispatch = JObject({key: value for key, value in params.v.items() if key != "_meta"})',
        '        dispatch = JObject({key: value for key, value in params.v.items() if key in ("name", "arguments")})',
    ),
    (
        "canonical_projection",
        "binding",
        "        canonical_dispatch = _object(_unwrap(json_decode(canonical, b)))",
        "        canonical_dispatch = dispatch",
    ),
    (
        "canonical_readback_bounds",
        "binding",
        "        canonical_dispatch = _object(_unwrap(json_decode(canonical, b)))",
        "        canonical_dispatch = _object(_unwrap(json_decode(canonical, MAXIMUM_BOUNDS)))",
    ),
    (
        "canonical_jcs_bounds",
        "binding",
        "        canonical = _unwrap(jcs_encode(dispatch, b))",
        "        canonical = _unwrap(jcs_encode(dispatch, MAXIMUM_BOUNDS))",
    ),
    (
        "typed_request_preflight",
        "binding",
        "        _request_jcs(operation, arguments, b)",
        "        pass",
    ),
    (
        "artifact_bounds",
        "binding",
        '                detached_artifact.artifact_digest(canonical, b), "tool-call: artifact digest"',
        '                detached_artifact.artifact_digest(canonical, MAXIMUM_BOUNDS), "tool-call: artifact digest"',
    ),
    (
        "hash_before_validation",
        "binding",
        "        decoded = _unwrap(json_decode(raw, b))",
        "        detached_artifact.artifact_digest(raw, b)\n        decoded = _unwrap(json_decode(raw, b))",
    ),
    ("object_kind", "schema", "    if not isinstance(value, JObject):", "    if False:"),
    (
        "required_properties",
        "schema",
        "    if not required.keys() <= members.keys():",
        "    if False:",
    ),
    ("optional_properties", "schema", "            check(members[name])", "            pass"),
    (
        "close_open_objects",
        "schema",
        "    members = _object(value)\n    if not required.keys() <= members.keys():",
        '    members = _object(value)\n    if not members.keys() <= required.keys() | (optional or {}).keys():\n        _fail("incorrect closed pinned object")\n    if not required.keys() <= members.keys():',
    ),
    ("string_kind", "schema", "    if not isinstance(value, JString):", "    if False:"),
    ("boolean_kind", "schema", "    if not isinstance(value, JBool):", "    if False:"),
    (
        "integer_lexical_only",
        "schema",
        "    if isinstance(value, JInt) or isinstance(value, JFloat) and value.v.is_integer():",
        "    if isinstance(value, JInt):",
    ),
    (
        "integer_fraction",
        "schema",
        "    if isinstance(value, JInt) or isinstance(value, JFloat) and value.v.is_integer():",
        "    if isinstance(value, (JInt, JFloat)):",
    ),
    (
        "integer_boolean",
        "schema",
        "    if isinstance(value, JInt) or isinstance(value, JFloat) and value.v.is_integer():",
        "    if isinstance(value, (JInt, JBool)) or isinstance(value, JFloat) and value.v.is_integer():",
    ),
    ("enum_values", "schema", "    if cast(JString, value).v not in allowed:", "    if False:"),
    ("array_kind", "schema", "    if not isinstance(value, JArray):", "    if False:"),
    (
        "anyof_as_allof",
        "schema",
        '    for check in alternatives:\n        try:\n            check(value)\n            return\n        except InvalidError:\n            pass\n    _fail("tool-call schema: anyOf")',
        "    for check in alternatives:\n        check(value)",
    ),
    (
        "anyof_as_oneof",
        "schema",
        '    for check in alternatives:\n        try:\n            check(value)\n            return\n        except InvalidError:\n            pass\n    _fail("tool-call schema: anyOf")',
        '    matched = 0\n    for check in alternatives:\n        try:\n            check(value)\n            matched += 1\n        except InvalidError:\n            pass\n    if matched != 1:\n        _fail("incorrect oneOf")',
    ),
    ("meta_name_grammar", "schema", "    if _META_NAME.fullmatch(name) is None:", "    if False:"),
    (
        "meta_prefix_grammar",
        "schema",
        "        if not all(_PREFIX_LABEL.fullmatch(label) for label in labels):",
        "        if False:",
    ),
    (
        "extension_prefix",
        "schema",
        "        metadata_prefix(key, mandatory=True)",
        "        metadata_prefix(key)",
    ),
    (
        "jsonvalue_restriction",
        "schema",
        "    _any_of(value, (_json_object, _items(_json_value), _string, _integer, _boolean))",
        "    return",
    ),
    (
        "elicit_scalar_contract",
        "schema",
        "    _any_of(value, (_items(_string), _string, _integer, _boolean))",
        "    _json_value(value)",
    ),
    (
        "tool_input_arbitrary_values",
        "schema",
        '        {"type": _literal(b"tool_use"), "id": _string, "name": _string, "input": _object_only},',
        '        {"type": _literal(b"tool_use"), "id": _string, "name": _string, "input": _json_object},',
    ),
    (
        "tool_result_boolean",
        "schema",
        '        {"_meta": _meta_object, "isError": _boolean},',
        '        {"_meta": _meta_object},',
    ),
    (
        "structured_content_unconstrained",
        "schema",
        '        {"_meta": _meta_object, "isError": _boolean},',
        '        {"_meta": _meta_object, "isError": _boolean, "structuredContent": _json_value},',
    ),
    (
        "sampling_content_alternatives",
        "schema",
        "        (_text_content, _image_content, _audio_content, _tool_use_content, _tool_result_content),",
        "        (_text_content, _image_content, _audio_content, _tool_use_content, _tool_result_content, _resource_link),",
    ),
    (
        "result_content_alternatives",
        "schema",
        "        value, (_text_content, _image_content, _audio_content, _resource_link, _embedded_resource)",
        "        value, (_text_content, _image_content, _audio_content, _resource_link, _embedded_resource, _tool_use_content)",
    ),
    (
        "root_file_prefix",
        "schema",
        '    if not cast(JString, members["uri"]).v.startswith(b"file://"):',
        "    if False:",
    ),
    (
        "priority_lower",
        "schema",
        "    if not isinstance(value, (JInt, JFloat)) or not 0 <= value.v <= 1:",
        "    if not isinstance(value, (JInt, JFloat)) or not value.v <= 1:",
    ),
    (
        "priority_upper",
        "schema",
        "    if not isinstance(value, (JInt, JFloat)) or not 0 <= value.v <= 1:",
        "    if not isinstance(value, (JInt, JFloat)) or not 0 <= value.v:",
    ),
    (
        "priority_number",
        "schema",
        "    if not isinstance(value, (JInt, JFloat)) or not 0 <= value.v <= 1:",
        "    if isinstance(value, (JInt, JFloat)) and not 0 <= value.v <= 1:",
    ),
]


@contextmanager
def mutant(name: str, owner: str, needle: str, replacement: str) -> Any:
    package = "bounded_authority_verifier"
    inputs_name = f"_tool_inputs_{name}"
    runtime_name = f"_tool_runtime_{name}"
    schema_name = f"_tool_schema_{name}"
    binding_name = f"_tool_binding_{name}"
    created = []
    try:
        for original, short_name, role in (
            (_inputs, inputs_name, "inputs"),
            (v2, runtime_name, "runtime"),
            (schema, schema_name, "schema"),
            (tool, binding_name, "binding"),
        ):
            source = Path(str(original.__file__)).read_text()
            if role == owner:
                assert source.count(needle) == 1, (name, source.count(needle))
                source = source.replace(needle, replacement, 1)
            source = source.replace(
                "from . import _tool_call_schema as schema",
                f"from . import {schema_name} as schema",
            )
            source = source.replace(
                "from ._inputs import _normalize_arg",
                f"from .{inputs_name} import _normalize_arg",
            ).replace(
                "from . import detached_artifact, v2",
                f"from . import detached_artifact\nfrom . import {runtime_name} as v2",
            )
            module = types.ModuleType(f"{package}.{short_name}")
            module.__package__ = package
            module.__file__ = str(original.__file__)
            module.__spec__ = importlib.util.spec_from_loader(module.__name__, loader=None)
            sys.modules[module.__name__] = module
            created.append(module.__name__)
            exec(compile(source, f"<{name}:{role}>", "exec"), module.__dict__)
        yield module
    finally:
        for name in reversed(created):
            sys.modules.pop(name, None)


def observed(module: Any, received: bytes, ctx: Any, bounds: Bounds) -> tuple[Any, ...]:
    try:
        result = module.prepare_tool_call(received, ctx, bounds)
    except Exception as error:
        return ("raised", type(error).__name__)
    if isinstance(result, Err):
        return ("invalid", str(result.error), hasattr(result, "value"))
    assert isinstance(result, Ok)
    value = result.value
    return (
        "valid",
        value.artifact,
        value.artifact_digest,
        value.artifact_format,
        value.operation,
        value.cast_arguments,
        value.dispatch_parameters,
        value.credentials.grant,
        value.credentials.proof,
        value.verification,
        repr(value),
        repr(value.credentials),
    )


@functools.lru_cache(maxsize=1)
def native_cases() -> list[tuple[bytes, dict[str, Any], Bounds, str, bool]]:
    request = frame(make_arrival())
    request["params"]["requestState"] = "x" * 100
    encoded = raw(request)
    prepared = unwrap(tool.prepare_tool_call(encoded, context()))
    cases = []
    for key in ("artifact_bytes", "jcs_bytes"):
        for change in (0, -1):
            cases.append(
                (encoded, {}, Bounds({key: len(prepared.artifact) + change}), "", change == 0)
            )
    cases.extend(
        (
            (encoded, {}, Bounds(), "extra", False),
            (encoded, {}, Bounds(), "subclass", False),
            (encoded, {"required_capabilities": ((),)}, Bounds(), "", False),
            (encoded, {"transit_metadata_keys": ("trace",) * 16}, Bounds(), "", True),
            (encoded, {"transit_metadata_keys": ("trace",) * 17}, Bounds(), "", False),
            (encoded, {"artifact_format": "unknown"}, Bounds(), "", False),
            (encoded, {"operation": "reconcile"}, Bounds(), "", False),
        )
    )
    for key, value in (("extra", 0), ("jsonrpc", "1.0"), ("method", "other")):
        changed = copy.deepcopy(request)
        changed[key] = value
        cases.append((raw(changed), {}, Bounds(), "", False))
    for key, value in ((REVISION, "other"), (LEVEL, "NOTICE")):
        changed = copy.deepcopy(request)
        changed["params"]["_meta"][key] = value
        cases.append((raw(changed), {}, Bounds(), "", False))
    changed = copy.deepcopy(request)
    changed["params"]["_meta"][CARRIER]["extra"] = None
    cases.append((raw(changed), {}, Bounds(), "", False))
    changed = copy.deepcopy(request)
    carried = changed["params"]["_meta"][CARRIER]
    carried["proof"] = carried["proof"].replace(".", "", 1)
    cases.append((raw(changed), {}, Bounds(), "", False))
    request["params"]["_meta"][CAPABILITIES] = {"custom": None}
    for count in (256, 257):
        cases.append(
            (
                raw(request),
                {"required_capabilities": (("custom",),) * count},
                Bounds(),
                "",
                count == 256,
            )
        )
    request = copy.deepcopy(request)
    request["params"]["arguments"] = {"a": {"b": {}}}
    cases.append((raw(request), {}, Bounds({"depth": 6}), "", False))
    return cases


def observations(module: Any) -> list[tuple[Any, ...]]:
    cases, sidecar = _load()
    result = []
    for case in cases:
        start, length = case["raw_offset"], case["raw_bytes"]
        result.append(
            observed(
                module,
                sidecar[start : start + length],
                module.ToolCallContext(**case["context"]),
                Bounds(case["bounds"]),
            )
        )
    for received, changes, bounds, mode, _valid in native_cases():
        ctx = module.ToolCallContext(
            **{
                "artifact_format": FORMAT,
                "operation": "process",
                "required_capabilities": (),
                "transit_metadata_keys": (),
                **changes,
            }
        )
        if mode == "extra":
            object.__setattr__(ctx, "extra", None)
        elif mode == "subclass":
            ctx = type("ContextSubclass", (module.ToolCallContext,), {})(FORMAT, "process", (), ())
        result.append(observed(module, received, ctx, bounds))
    # The trace targets the actual native SHA constructor, with a positive and negative control.
    for case in (cases[0], cases[1]):
        start, length = case["raw_offset"], case["raw_bytes"]
        calls = 0

        def trace(_frame: Any, event: str, arg: Any) -> None:
            nonlocal calls
            if event == "c_call" and arg is hashlib.sha256:
                calls += 1

        previous = sys.getprofile()
        try:
            sys.setprofile(trace)
            outcome = observed(
                module,
                sidecar[start : start + length],
                module.ToolCallContext(**case["context"]),
                Bounds(case["bounds"]),
            )
        finally:
            sys.setprofile(previous)
        result.append((outcome, calls))
    return result


@functools.lru_cache(maxsize=1)
def baseline() -> list[tuple[Any, ...]]:
    check_known_answers()
    result = observations(tool)
    for outcome, case in zip(result[745:-2], native_cases(), strict=True):
        assert (outcome[0] == "valid") == case[-1]
    assert result[-2][1] > 0 and result[-1][1] == 0
    return result


def test_tool_call_mutation_control_restores_actual_pinned_behavior() -> None:
    needle = "        _scan_ijson(decoded)"
    with mutant("control", "binding", needle, needle) as control:
        equal = observations(control) == baseline()
        assert equal


@pytest.mark.parametrize("name,owner,needle,replacement", MUTATIONS, ids=[m[0] for m in MUTATIONS])
def test_tool_call_guard_mutations(name: str, owner: str, needle: str, replacement: str) -> None:
    with mutant(name, owner, needle, replacement) as changed:
        different = observations(changed) != baseline()
        assert different, name
