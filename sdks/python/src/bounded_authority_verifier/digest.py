"""The request digest (spec/bap-v1.md § Signing and digest inputs, L238-264)::

    base64url(SHA-256("BAP1-REQUEST\\0" || JCS([operation, typed(cast_arguments)])))

The prefix is exact ASCII including its final zero byte (REQ1-SIGNING-digest-prefix). ``typed()``
projects the tagged JSON algebra to the closed ``["tag", value]`` JSON form before JCS, preserving the
int/float distinction (REQ1-SELECTOR-semantic-identity depends on it).

The v2 profile (contract-major 2) uses the byte-distinct ``BAP2-REQUEST\\0`` separator over the
same projection and bounds; ``request_digest_v2`` is that variant. The two digests never collide
across majors (different prefix bytes, REQ1-SIGNING-digest-prefix per major).
"""

from __future__ import annotations

from ._inputs import _text
from .base64url import base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .ed25519 import sha256
from .error import InvalidError, Ok, Result, _fail, _invalid_error, _unwrap, err
from .jcs import jcs_encode
from .json_alg import (
    JArray,
    JBool,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    Tagged,
    _normalize_tagged,
    str_utf8,
)

REQUEST_PREFIX = b"BAP1-REQUEST\x00"
"""The 13-byte ASCII prefix including its final zero byte (REQ1-SIGNING-digest-prefix)."""

REQUEST_PREFIX_V2 = b"BAP2-REQUEST\x00"
"""The v2 (contract-major 2) domain separator: same shape, byte-distinct from the v1 prefix."""


def typed_project(value: Tagged) -> Result[Tagged]:
    """``typed()`` projection: tagged value → ``["tag", value]`` JSON array (spec/bap-v1.md).

    - ``null`` → ``["null"]``; ``bool`` → ``["boolean", v]``; ``int`` → ``["integer", v]``;
      ``float`` → ``["float", v]``; ``string`` → ``["string", v]``;
    - ``array`` → ``["array", [typed(v)...]]``; ``object`` → ``["object", {k: typed(v)...}]``
    """
    try:
        value = _normalize_tagged(value, MAXIMUM_BOUNDS)
        return Ok(_typed_project(value))
    except InvalidError:
        return err()


def _typed_project(value: Tagged) -> Tagged:
    if isinstance(value, JNull):
        return JArray((JString(_unwrap(str_utf8("null"))),))
    if isinstance(value, JBool):
        return JArray((JString(_unwrap(str_utf8("boolean"))), JBool(value.v)))
    if isinstance(value, JInt):
        return JArray((JString(_unwrap(str_utf8("integer"))), JInt(value.v)))
    if isinstance(value, JFloat):
        return JArray((JString(_unwrap(str_utf8("float"))), JFloat(value.v)))
    if isinstance(value, JString):
        return JArray((JString(_unwrap(str_utf8("string"))), JString(value.v)))
    if isinstance(value, JArray):
        return JArray(
            (JString(_unwrap(str_utf8("array"))), JArray(tuple(_typed_project(i) for i in value.v)))
        )
    if isinstance(value, JObject):
        out = {k: _typed_project(v) for k, v in value.v.items()}
        return JArray((JString(_unwrap(str_utf8("object"))), JObject(out)))
    raise _invalid_error("typed: unknown tag")  # unreachable: the algebra is closed


def request_digest(
    operation: str, cast_arguments: Tagged, bounds: Bounds = MAXIMUM_BOUNDS
) -> Result[bytes]:
    """``request_digest(operation, cast_arguments, bounds?)``. Returns the raw 32-byte digest.

    ``operation`` is validated printable ASCII 1..128.
    """
    try:
        operation = _text(operation)
        cast_arguments = _normalize_tagged(cast_arguments, bounds)
        return Ok(_request_digest_with_prefix(REQUEST_PREFIX, operation, cast_arguments, bounds))
    except InvalidError:
        return err()


def request_digest_v2(
    operation: str, cast_arguments: Tagged, bounds: Bounds = MAXIMUM_BOUNDS
) -> Result[bytes]:
    """The v2-profile request digest (BAP2-REQUEST\\0 separator, identical projection + bounds)."""
    try:
        operation = _text(operation)
        cast_arguments = _normalize_tagged(cast_arguments, bounds)
        return Ok(_request_digest_with_prefix(REQUEST_PREFIX_V2, operation, cast_arguments, bounds))
    except InvalidError:
        return err()


def _request_digest_with_prefix(
    prefix: bytes, operation: str, cast_arguments: Tagged, bounds: Bounds
) -> bytes:
    """The shared digest core: prefix || SHA-256 over JCS([operation, typed(cast_arguments)]).

    The prefix is a module constant, never caller-supplied (REQ1-SIGNING-digest-prefix: the
    domain separator is fixed per profile major).
    """
    return _unwrap(sha256(prefix, _request_jcs(operation, cast_arguments, bounds)))


def _request_jcs(operation: str, cast_arguments: Tagged, bounds: Bounds) -> bytes:
    """Return the bounded JCS request bytes; callers prepend their own domain."""
    # Re-validate caller-supplied bounds (a hand-crafted Bounds can widen limits).
    b = _unwrap(coerce_bounds(bounds))
    op_bytes = _unwrap(str_utf8(operation))
    if not (1 <= len(op_bytes) <= _unwrap(bounds_resolve(b, "operation_bytes"))):
        _fail("request_digest: operation bound")
    for byte in op_bytes:
        if byte < 0x20 or byte > 0x7E:
            _fail("request_digest: operation printable ASCII")
    # The projection: [operation_string, typed(cast_arguments)].
    projected = _unwrap(typed_project(cast_arguments))
    array: Tagged = JArray((JString(op_bytes), projected))
    # Per-node bounds on the TYPED projection (not the raw args): `typed` deepens/triples the tree, so
    # the depth boundary is ~15 (not 32) and total_nodes is reachable inline.
    if not _within_tagged_bounds(array, 0, b):
        _fail("request_digest: cast_arguments bounds")
    if _count_tagged_nodes(array) > _unwrap(bounds_resolve(b, "total_nodes")):
        _fail("request_digest: total_nodes")
    jcs = _unwrap(jcs_encode(array, b))
    if len(jcs) > _unwrap(bounds_resolve(b, "jcs_bytes")):
        _fail("request_digest: jcs_bytes")
    return jcs


def _within_tagged_bounds(v: Tagged, level: int, bounds: Bounds) -> bool:
    """Apply per-node tagged-algebra limits (spec/bap-v1.md §17, REQ1-BOUNDS-ordering)."""
    if isinstance(v, (JNull, JBool)):
        return level <= _unwrap(bounds_resolve(bounds, "depth"))
    if isinstance(v, JInt):
        return level <= _unwrap(bounds_resolve(bounds, "depth")) and abs(v.v) <= _unwrap(
            bounds_resolve(bounds, "integer_magnitude")
        )
    if isinstance(v, JFloat):
        return (
            level <= _unwrap(bounds_resolve(bounds, "depth"))
            and v.v == v.v  # not NaN
            and v.v not in (float("inf"), float("-inf"))
            and abs(v.v) <= _unwrap(bounds_resolve(bounds, "float_magnitude"))
        )
    if isinstance(v, JString):
        return level <= _unwrap(bounds_resolve(bounds, "depth")) and len(v.v) <= _unwrap(
            bounds_resolve(bounds, "string_bytes")
        )
    if isinstance(v, JArray):
        return (
            level < _unwrap(bounds_resolve(bounds, "depth"))
            and len(v.v) <= _unwrap(bounds_resolve(bounds, "array_items"))
            and all(_within_tagged_bounds(item, level + 1, bounds) for item in v.v)
        )
    if isinstance(v, JObject):
        return (
            level < _unwrap(bounds_resolve(bounds, "depth"))
            and len(v.v) <= _unwrap(bounds_resolve(bounds, "object_members"))
            and all(_within_tagged_bounds(val, level + 1, bounds) for val in v.v.values())
        )
    return False  # type: ignore[unreachable] # unreachable: the algebra is closed


def _count_tagged_nodes(v: Tagged) -> int:
    """Node count: one node per value (scalar OR container); object keys are not nodes."""
    if isinstance(v, JArray):
        return 1 + sum(_count_tagged_nodes(item) for item in v.v)
    if isinstance(v, JObject):
        return 1 + sum(_count_tagged_nodes(val) for val in v.v.values())
    return 1


def request_digest_b64url(
    operation: str, cast_arguments: Tagged, bounds: Bounds = MAXIMUM_BOUNDS
) -> Result[str]:
    """base64url-encoded form (for comparison against proof.ba_req which is base64url).

    Returns Ok<str> | Err (bounds threaded into the digest).
    """
    try:
        operation = _text(operation)
        cast_arguments = _normalize_tagged(cast_arguments, bounds)
        raw = _unwrap(request_digest(operation, cast_arguments, bounds))
        return Ok(_unwrap(base64url_encode(raw)).decode("ascii"))
    except InvalidError:
        return err()
