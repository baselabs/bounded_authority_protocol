"""Pure preparation of the pinned standard-output tool-call artifact.

Preparation validates and binds supplied bytes. It does not select trust, verify credentials,
read a pipe, reserve replay, authorize an operation, or dispatch a tool.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import cast

from . import _tool_call_schema as schema
from . import detached_artifact, v2
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import _scan_compact
from .digest import _request_jcs
from .error import Result, _fail, _unwrap
from .jcs import jcs_encode
from .json_alg import JArray, JInt, JObject, JString, Tagged, json_decode, str_utf8

TOOL_CALL_FORMAT = "io.bounded-authority/mcp-tool-call"
_FORMAT_REVISIONS = {TOOL_CALL_FORMAT: b"2026-07-28"}
_CARRIER = "io.bounded-authority/capability-authorization"
_REVISION = "io.modelcontextprotocol/protocolVersion"
_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_FIXED_META = frozenset(
    {
        _CARRIER,
        _REVISION,
        _CAPABILITIES,
        "io.modelcontextprotocol/clientInfo",
        "progressToken",
        "io.modelcontextprotocol/logLevel",
    }
)
_OVERRIDE_NAMES = frozenset(
    {
        "name",
        "arguments",
        "projection",
        "format",
        "artifact_format",
        "authority",
        "skip-check",
    }
)
_FRAME = frozenset({"jsonrpc", "id", "method", "params"})
_PARAMS = frozenset({"_meta", "name", "arguments", "inputResponses", "requestState"})


@dataclass(frozen=True, repr=False)
class ToolCallContext:
    """Host-selected operation, projection revision and permitted capability and metadata paths."""

    artifact_format: str
    operation: str
    required_capabilities: Sequence[Sequence[str]]
    transit_metadata_keys: Sequence[str]

    def __repr__(self) -> str:
        return "ToolCallContext(redacted)"


@dataclass(frozen=True, repr=False)
class ToolCallCredentials:
    """Raw carried credentials; this value asserts no verification result."""

    grant: bytes
    proof: bytes

    def __repr__(self) -> str:
        return "ToolCallCredentials(redacted)"


@dataclass(frozen=True, repr=False)
class PreparedToolCall:
    """Bounded canonical dispatch, carried raw credentials and artifact digest; no authority."""

    artifact: bytes
    artifact_digest: bytes
    artifact_format: str
    operation: str
    cast_arguments: JObject
    credentials: ToolCallCredentials
    dispatch_parameters: JObject
    verification: str = field(default="not_evaluated", init=False)

    def __repr__(self) -> str:
        return "PreparedToolCall(redacted)"


def _context_text(value: str) -> bytes:
    if type(value) is not str or not v2._is_well_formed(value):
        _fail("tool-call context: string")
    return _unwrap(str_utf8(value))


def _context(context: ToolCallContext, bounds: Bounds) -> frozenset[str]:
    detached_artifact._exact_record(context, ToolCallContext)
    format_bytes = _context_text(context.artifact_format)
    v2._require_operation(JString(format_bytes), "artifact_format", bounds)
    if context.artifact_format not in _FORMAT_REVISIONS:
        _fail("tool-call context: format")
    operation = _context_text(context.operation)
    v2._require_operation(JString(operation), "operation", bounds)
    # Existing structural ceilings bound configured collections; no new public Bounds key.
    if type(context.required_capabilities) not in (list, tuple):
        _fail("tool-call context: capability paths")
    if len(context.required_capabilities) > _unwrap(bounds_resolve(bounds, "array_items")):
        _fail("tool-call context: capability count")
    for path in context.required_capabilities:
        if type(path) not in (list, tuple):
            _fail("tool-call context: capability path")
        if not 1 <= len(path) <= _unwrap(bounds_resolve(bounds, "path_segments")):
            _fail("tool-call context: capability path bound")
        for key in path:
            if len(_context_text(key)) > _unwrap(bounds_resolve(bounds, "key_bytes")):
                _fail("tool-call context: capability key bound")
    if type(context.transit_metadata_keys) not in (list, tuple):
        _fail("tool-call context: transit keys")
    if len(context.transit_metadata_keys) > min(16, _unwrap(bounds_resolve(bounds, "array_items"))):
        _fail("tool-call context: transit count")
    transit: set[str] = set()
    for key in context.transit_metadata_keys:
        if len(_context_text(key)) > _unwrap(bounds_resolve(bounds, "key_bytes")):
            _fail("tool-call context: transit key bound")
        prefix = schema.metadata_prefix(key)
        if key in _FIXED_META or key in _OVERRIDE_NAMES:
            _fail("tool-call context: fixed or override metadata")
        if prefix == ("io", "bounded-authority"):
            _fail("tool-call context: authority namespace")
        if len(prefix) >= 2 and prefix[1] in ("mcp", "modelcontextprotocol"):
            _fail("tool-call context: MCP namespace")
        transit.add(key)
    return frozenset(transit)


def _noncharacter(character: str) -> bool:
    point = ord(character)
    return 0xFDD0 <= point <= 0xFDEF or point & 0xFFFF in (0xFFFE, 0xFFFF)


def _scan_ijson(value: Tagged) -> None:
    """Scan the ENTIRE decoded frame, including excluded metadata and every member name."""
    if isinstance(value, JString):
        if any(_noncharacter(character) for character in value.v.decode("utf-8")):
            _fail("tool-call: I-JSON string")
    elif isinstance(value, JArray):
        for child in value.v:
            _scan_ijson(child)
    elif isinstance(value, JObject):
        for key, child in value.v.items():
            if any(_noncharacter(character) for character in key):
                _fail("tool-call: I-JSON member name")
            _scan_ijson(child)


def _object(value: Tagged | None) -> JObject:
    if not isinstance(value, JObject):
        _fail("tool-call: object")
    return value


def _string(value: Tagged | None) -> bytes:
    if not isinstance(value, JString):
        _fail("tool-call: string")
    return value.v


def _credentials(value: Tagged | None, bounds: Bounds) -> ToolCallCredentials:
    members = _object(value).v
    if frozenset(members) != frozenset({"grant", "proof"}):
        _fail("tool-call: carrier member set")
    grant, proof = _string(members["grant"]), _string(members["proof"])
    # Reuse the existing bounded compact SHAPE scanner. No header/payload/signature decode.
    _scan_compact(grant, bounds)
    _scan_compact(proof, bounds)
    return ToolCallCredentials(grant, proof)


def _required_capabilities(capabilities: JObject, paths: Sequence[Sequence[str]]) -> None:
    # Known declaration shapes have already passed the pinned schema validator.
    # For arbitrary extension capabilities the terminal requirement is presence, not truthiness.
    for path in paths:
        current: Tagged = capabilities
        for key in path:
            if not isinstance(current, JObject) or key not in current.v:
                _fail("tool-call: required capability")
            current = current.v[key]


@v2._closed_shape(native=True)
def prepare_tool_call(
    raw: bytes,
    context: ToolCallContext,
    bounds: Bounds | None = None,
) -> Result[PreparedToolCall]:
    """Validate the complete tool-call frame before projecting and hashing dispatch parameters."""

    def body() -> PreparedToolCall:
        if type(raw) is not bytes:
            _fail("tool-call: raw byte type")
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        transit = _context(context, b)
        # This is the shared hostile-input decoder. It owns all raw byte/lexeme/structure bounds.
        decoded = _unwrap(json_decode(raw, b))
        _scan_ijson(decoded)
        frame = _object(decoded).v
        if frozenset(frame) != _FRAME:
            _fail("tool-call: frame member set")
        if _string(frame["jsonrpc"]) != b"2.0" or _string(frame["method"]) != b"tools/call":
            _fail("tool-call: frame literals")
        # Intentionally lexical, unlike mathematical integer slots in the MCP schema.
        if not isinstance(frame["id"], (JString, JInt)):
            _fail("tool-call: request id")
        params = _object(frame["params"])
        if not {"_meta", "name"} <= params.v.keys() or not params.v.keys() <= _PARAMS:
            _fail("tool-call: parameter member set")
        metadata = _object(params.v["_meta"])
        if not {_CARRIER, _REVISION, _CAPABILITIES} <= metadata.v.keys():
            _fail("tool-call: required metadata")
        if not metadata.v.keys() <= _FIXED_META | transit:
            _fail("tool-call: closed metadata")
        schema.validate_params(params)
        operation = v2._require_operation(params.v["name"], "name", b)
        if operation != context.operation:
            _fail("tool-call: operation mismatch")
        if _string(metadata.v[_REVISION]) != _FORMAT_REVISIONS[context.artifact_format]:
            _fail("tool-call: format revision")
        credentials = _credentials(metadata.v[_CARRIER], b)
        _required_capabilities(_object(metadata.v[_CAPABILITIES]), context.required_capabilities)

        dispatch = JObject({key: value for key, value in params.v.items() if key != "_meta"})
        canonical = _unwrap(jcs_encode(dispatch, b))
        # Numeric tags must be a function of these exact bytes, never retained from the raw frame.
        canonical_dispatch = _object(_unwrap(json_decode(canonical, b)))
        arguments = _object(canonical_dispatch.v.get("arguments", JObject({})))
        # The existing canonical REQUEST material owner validates typed-projection bounds.
        # It performs no request hash. All refusals above and here precede artifact hashing.
        _request_jcs(operation, arguments, b)
        digest = cast(
            bytes,
            v2._require_ok(
                detached_artifact.artifact_digest(canonical, b), "tool-call: artifact digest"
            ),
        )
        return PreparedToolCall(
            artifact=canonical,
            artifact_digest=digest,
            artifact_format=context.artifact_format,
            operation=operation,
            cast_arguments=arguments,
            credentials=credentials,
            dispatch_parameters=canonical_dispatch,
        )

    return v2._trying(body)
