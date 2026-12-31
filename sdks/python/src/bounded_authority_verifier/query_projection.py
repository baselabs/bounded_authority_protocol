"""Projection of already coerced client-query data, before server policy.

The source tuples are a Python representation of the ruled descriptor/filter algebra, not
an engine adapter or a replacement artifact grammar. Artifact tokens use typed_project.
This module neither hashes requests nor authorizes or executes a query.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, cast

from . import detached_artifact, v2
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .digest import _count_tagged_nodes, _request_jcs, _within_tagged_bounds, typed_project
from .error import Result, _fail, _invalid_error, _unwrap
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
    json_decode,
    str_utf8,
)

QUERY_PROJECTION_FORMAT = "io.bounded-authority/query-projection"
_FIELDS = frozenset({"resource", "field", "arguments", "filter", "selections", "sort", "page"})
_COMPARISONS = frozenset({"eq", "ne", "lt", "lte", "gt", "gte"})


@dataclass(frozen=True, repr=False)
class NormalizedQuery:
    """Already-coerced query descriptor data before server policy or execution."""

    resource: str
    field: str
    arguments: object
    filter: object
    selections: object
    sort: object
    page: object

    def __repr__(self) -> str:
        return "NormalizedQuery(redacted)"


def _text(value: object, limit: int, *, nonempty: bool = False) -> bytes:
    # Check character count before allocating UTF-8, whose size is at least that count.
    if type(value) is not str or len(value) > limit or not v2._is_well_formed(value):
        _fail("query projection: UTF-8 string")
    encoded = _unwrap(str_utf8(value))
    if len(encoded) > limit or nonempty and not encoded:
        _fail("query projection: string bound")
    return encoded


def _sequence(value: object, limit: int) -> list[Any] | tuple[Any, ...]:
    if type(value) not in (tuple, list) or len(cast(Any, value)) > limit:
        _fail("query projection: bounded sequence")
    return cast(list[Any] | tuple[Any, ...], value)


def _token(value: object, bounds: Bounds) -> tuple[str, list[Any] | tuple[Any, ...]]:
    parts = _sequence(value, _unwrap(bounds_resolve(bounds, "array_items")))
    if not parts or type(parts[0]) is not str or len(parts[0]) > 7:
        _fail("query projection: closed source token")
    return parts[0], parts


def _arity(parts: list[Any] | tuple[Any, ...], width: int) -> None:
    if len(parts) != width:
        _fail("query projection: exact arity")


def _key(value: Tagged, bounds: Bounds) -> bytes:
    return _unwrap(jcs_encode(_unwrap(typed_project(value)), bounds))


def _ordered(values: list[Tagged], bounds: Bounds, *, unique: bool) -> tuple[Tagged, ...]:
    # Encode each child once; comparisons operate only on cached unsigned bytes.
    keyed = sorted(((_key(value, bounds), value) for value in values), key=lambda item: item[0])
    result: list[Tagged] = []
    previous: bytes | None = None
    for material, value in keyed:
        if not unique or material != previous:
            result.append(value)
        previous = material
    return tuple(result)


def _check_order(values: tuple[Tagged, ...], bounds: Bounds, *, unique: bool) -> None:
    previous: bytes | None = None
    for value in values:
        current = _key(value, bounds)
        if previous is not None and (current < previous or unique and current == previous):
            _fail("query projection: canonical collection")
        previous = current


class _Builder:
    """Bound source semantic nodes before allocating each corresponding output container."""

    def __init__(self, bounds: Bounds) -> None:
        self.bounds = bounds
        self.remaining = _unwrap(bounds_resolve(bounds, "total_nodes"))

    def enter(self, level: int, *, container: bool = False) -> None:
        self.remaining -= 1
        depth = _unwrap(bounds_resolve(self.bounds, "depth"))
        if self.remaining < 0 or level > depth or container and level == depth:
            _fail("query projection: source traversal bound")

    def string(self, value: object, level: int) -> JString:
        self.enter(level)
        return JString(_text(value, _unwrap(bounds_resolve(self.bounds, "string_bytes"))))

    def path(self, value: object, level: int) -> JArray:
        self.enter(level, container=True)
        parts = _sequence(
            value,
            min(
                _unwrap(bounds_resolve(self.bounds, "path_segments")),
                _unwrap(bounds_resolve(self.bounds, "array_items")),
            ),
        )
        if not parts:
            _fail("query projection: nonempty field path")
        projected: list[JString] = []
        for part in parts:
            self.enter(level + 1)
            projected.append(
                JString(
                    _text(part, _unwrap(bounds_resolve(self.bounds, "string_bytes")), nonempty=True)
                )
            )
        return JArray(tuple(projected))

    def members(self, value: object, level: int) -> JObject:
        self.enter(level, container=True)
        members = _sequence(value, _unwrap(bounds_resolve(self.bounds, "object_members")))
        result: dict[str, Tagged] = {}
        for item in members:
            pair = _sequence(item, 2)
            _arity(pair, 2)
            name = _text(pair[0], _unwrap(bounds_resolve(self.bounds, "key_bytes"))).decode("utf-8")
            if name in result:
                _fail("query projection: duplicate object member")
            result[name] = self.value(pair[1], level + 1)
        return JObject(result)

    def value(self, value: object, level: int) -> Tagged:
        kind, parts = _token(value, self.bounds)
        _arity(parts, 1 if kind == "null" else 2)
        if kind == "null":
            self.enter(level)
            return JNull()
        if kind == "boolean":
            self.enter(level)
            if type(parts[1]) is not bool:
                _fail("query projection: Boolean source")
            return JBool(parts[1])
        if kind == "integer":
            self.enter(level)
            if type(parts[1]) is not int or abs(parts[1]) > _unwrap(
                bounds_resolve(self.bounds, "integer_magnitude")
            ):
                _fail("query projection: integer source")
            return JInt(parts[1])
        if kind == "float":
            self.enter(level)
            source = parts[1]
            # Engine Float coercion/materialization belongs to its explicit adapter. The
            # table receives native binary64 and never infers schema type from its value.
            if type(source) is not float:
                _fail("query projection: float source")
            result = source
            if not math.isfinite(result) or abs(result) > _unwrap(
                bounds_resolve(self.bounds, "float_magnitude")
            ):
                _fail("query projection: float magnitude")
            return JFloat(result)
        if kind == "enum":
            # A schema enum name is required; no identifier regex or name guessing is added.
            name = self.string(parts[1], level)
            if not name.v:
                _fail("query projection: missing enum name")
            return name
        if kind == "string":
            return self.string(parts[1], level)
        if kind == "list":
            self.enter(level, container=True)
            members = _sequence(parts[1], _unwrap(bounds_resolve(self.bounds, "array_items")))
            return JArray(tuple(self.value(member, level + 1) for member in members))
        if kind == "object":
            return self.members(parts[1], level)
        raise _invalid_error("query projection: unknown source descriptor")

    def filter_node(self, value: object, level: int) -> JArray:
        operator, parts = _token(value, self.bounds)
        self.enter(level, container=True)
        token = self.string(operator, level + 1)
        if operator in ("true", "false"):
            _arity(parts, 1)
            return JArray((token,))
        if operator in ("and", "or"):
            _arity(parts, 2)
            children = _sequence(parts[1], _unwrap(bounds_resolve(self.bounds, "array_items")))
            if not children:
                _fail("query projection: nonempty Boolean children")
            self.enter(level + 1, container=True)
            normalized: list[Tagged] = [self.filter_node(child, level + 2) for child in children]
            return JArray((token, JArray(_ordered(normalized, self.bounds, unique=False))))
        if operator == "not":
            _arity(parts, 2)
            return JArray((token, self.filter_node(parts[1], level + 1)))
        if operator == "is_null":
            _arity(parts, 2)
            return JArray((token, self.path(parts[1], level + 1)))
        if operator in _COMPARISONS:
            _arity(parts, 3)
            path = self.path(parts[1], level + 1)
            operand = self.value(parts[2], level + 1)
            if operator in ("eq", "ne") and isinstance(operand, JNull):
                _fail("query projection: explicit null predicate")
            return JArray((token, path, operand))
        if operator == "in":
            _arity(parts, 3)
            path = self.path(parts[1], level + 1)
            self.enter(level + 1, container=True)
            sources = _sequence(parts[2], _unwrap(bounds_resolve(self.bounds, "array_items")))
            if not sources:
                _fail("query projection: nonempty membership values")
            values = [self.value(source, level + 2) for source in sources]
            if any(isinstance(value, JNull) for value in values):
                _fail("query projection: explicit null predicate")
            return JArray((token, path, JArray(_ordered(values, self.bounds, unique=True))))
        raise _invalid_error("query projection: unknown filter operator")

    def selections(self, value: object, level: int) -> JArray:
        self.enter(level, container=True)
        paths = _sequence(value, _unwrap(bounds_resolve(self.bounds, "array_items")))
        return JArray(
            _ordered([self.path(path, level + 1) for path in paths], self.bounds, unique=True)
        )

    def sort(self, value: object, level: int) -> JArray:
        self.enter(level, container=True)
        sources = _sequence(value, _unwrap(bounds_resolve(self.bounds, "array_items")))
        paths: set[bytes] = set()
        pairs: list[JArray] = []
        for source in sources:
            pair = _sequence(source, min(2, _unwrap(bounds_resolve(self.bounds, "array_items"))))
            _arity(pair, 2)
            self.enter(level + 1, container=True)
            path = self.path(pair[0], level + 2)
            key = _key(path, self.bounds)
            if key in paths:
                _fail("query projection: repeated sort path")
            paths.add(key)
            direction = self.string(pair[1], level + 2)
            if direction.v not in (b"asc", b"desc"):
                _fail("query projection: sort direction")
            pairs.append(JArray((path, direction)))
        return JArray(tuple(pairs))

    def page(self, value: object, level: int) -> JObject:
        self.enter(level, container=True)
        if type(value) is not dict:
            _fail("query projection: page object")
        entries = cast(dict[object, object], value)
        if len(entries) > min(2, _unwrap(bounds_resolve(self.bounds, "object_members"))):
            _fail("query projection: page object")
        result: dict[str, Tagged] = {}
        for name, number in entries.items():
            if type(name) is not str or name not in ("limit", "offset"):
                _fail("query projection: page member")
            self.enter(level + 1)
            if type(number) is not int or not 0 <= number <= _unwrap(
                bounds_resolve(self.bounds, "integer_magnitude")
            ):
                _fail("query projection: nonnegative integer page")
            result[name] = JInt(number)
        return JObject(result)


def _array(value: Tagged) -> JArray:
    if not isinstance(value, JArray):
        _fail("query projection: array output")
    return value


def _string(value: Tagged) -> JString:
    if not isinstance(value, JString):
        _fail("query projection: string output")
    return value


def _path_output(value: Tagged, bounds: Bounds) -> None:
    path = _array(value).v
    if not 1 <= len(path) <= _unwrap(bounds_resolve(bounds, "path_segments")):
        _fail("query projection: output path")
    for segment in path:
        if not _string(segment).v:
            _fail("query projection: nonempty output path segment")


def _filter_output(value: Tagged, bounds: Bounds) -> None:
    parts = _array(value).v
    if not parts:
        _fail("query projection: output filter")
    operator = _string(parts[0]).v
    if operator in (b"true", b"false"):
        if len(parts) != 1:
            _fail("query projection: output truth arity")
        return
    if operator in (b"and", b"or"):
        if len(parts) != 2 or not _array(parts[1]).v:
            _fail("query projection: output Boolean arity")
        children = _array(parts[1]).v
        for child in children:
            _filter_output(child, bounds)
        _check_order(children, bounds, unique=False)
        return
    if operator == b"not":
        if len(parts) != 2:
            _fail("query projection: output negation arity")
        _filter_output(parts[1], bounds)
        return
    if operator == b"is_null":
        if len(parts) != 2:
            _fail("query projection: output null arity")
        _path_output(parts[1], bounds)
        return
    if operator in (b"eq", b"ne", b"lt", b"lte", b"gt", b"gte"):
        if len(parts) != 3:
            _fail("query projection: output comparison arity")
        _path_output(parts[1], bounds)
        if operator in (b"eq", b"ne") and isinstance(parts[2], JNull):
            _fail("query projection: output null comparison")
        return
    if operator == b"in":
        if len(parts) != 3 or not _array(parts[2]).v:
            _fail("query projection: output membership arity")
        _path_output(parts[1], bounds)
        if any(isinstance(value, JNull) for value in _array(parts[2]).v):
            _fail("query projection: output null membership")
        _check_order(_array(parts[2]).v, bounds, unique=True)
        return
    _fail("query projection: output operator")


def _output(value: Tagged, bounds: Bounds) -> JObject:
    detached_artifact._validate_argument_shape(value, bounds)
    if not _within_tagged_bounds(value, 0, bounds) or _count_tagged_nodes(value) > _unwrap(
        bounds_resolve(bounds, "total_nodes")
    ):
        _fail("query projection: output bounds")
    if not isinstance(value, JObject) or frozenset(value.v) != _FIELDS:
        _fail("query projection: seven output members")
    members = value.v
    for name in ("resource", "field"):
        if not _string(members[name]).v:
            _fail("query projection: nonempty output name")
    if not isinstance(members["arguments"], JObject):
        _fail("query projection: arguments object")
    _filter_output(members["filter"], bounds)
    selected = _array(members["selections"]).v
    for path in selected:
        _path_output(path, bounds)
    _check_order(selected, bounds, unique=True)
    seen: set[bytes] = set()
    for pair in _array(members["sort"]).v:
        parts = _array(pair).v
        if len(parts) != 2:
            _fail("query projection: output sort pair")
        _path_output(parts[0], bounds)
        key = _key(parts[0], bounds)
        if key in seen or _string(parts[1]).v not in (b"asc", b"desc"):
            _fail("query projection: output sort")
        seen.add(key)
    page = members["page"]
    if not isinstance(page, JObject) or not page.v.keys() <= {"limit", "offset"}:
        _fail("query projection: output page members")
    for number in page.v.values():
        if not isinstance(number, JInt) or number.v < 0:
            _fail("query projection: output page type")
    return value


def _inverse(value: Tagged, bounds: Bounds) -> Tagged:
    parts = _array(value).v
    if not parts:
        _fail("query projection: empty typed token")
    kind = _string(parts[0]).v
    if kind == b"null":
        if len(parts) != 1:
            _fail("query projection: null token arity")
        return JNull()
    if len(parts) != 2:
        _fail("query projection: typed token arity")
    payload = parts[1]
    if kind == b"boolean" and isinstance(payload, JBool):
        return payload
    if kind == b"integer" and isinstance(payload, JInt):
        return payload
    if kind == b"float" and isinstance(payload, (JInt, JFloat)):
        number = float(payload.v)
        if math.isfinite(number) and abs(number) <= _unwrap(
            bounds_resolve(bounds, "float_magnitude")
        ):
            return JFloat(number)
        _fail("query projection: float token bound")
    if kind == b"string" and isinstance(payload, JString):
        return payload
    if kind == b"array" and isinstance(payload, JArray):
        return JArray(tuple(_inverse(member, bounds) for member in payload.v))
    if kind == b"object" and isinstance(payload, JObject):
        return JObject({name: _inverse(member, bounds) for name, member in payload.v.items()})
    raise _invalid_error("query projection: closed typed token")


def _minimum_request(value: JObject, bounds: Bounds) -> None:
    # Necessary minimum envelope only: the helper has no operation parameter.
    # The host MUST still compute the actual major-2 digest with its configured operation.
    _request_jcs("_", value, bounds)


def _material(value: Tagged, bounds: Bounds) -> bytes:
    projected = _output(value, bounds)
    encoded = _unwrap(jcs_encode(_unwrap(typed_project(projected)), bounds))
    if len(encoded) > min(
        _unwrap(bounds_resolve(bounds, "json_bytes")),
        _unwrap(bounds_resolve(bounds, "artifact_bytes")),
    ):
        _fail("query projection: artifact byte bound")
    # Same-bounds readback preserves constructor/inverse parity when JCS expands number lexemes
    # or renders an integral float as an integer lexeme under a tighter integer magnitude.
    restored = _output(_inverse(_unwrap(json_decode(encoded, bounds)), bounds), bounds)
    _minimum_request(restored, bounds)
    return encoded


@v2._closed_shape(native=True)
def project_query(
    normalized_query: NormalizedQuery, bounds: Bounds | None = None
) -> Result[JObject]:
    """Validate the source query algebra and return its bounded canonical projection."""

    def body() -> JObject:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        detached_artifact._exact_record(normalized_query, NormalizedQuery)
        if len(_FIELDS) > _unwrap(bounds_resolve(b, "object_members")):
            _fail("query projection: root object members")
        builder = _Builder(b)
        builder.enter(0, container=True)
        output = JObject(
            {
                "resource": builder.string(normalized_query.resource, 1),
                "field": builder.string(normalized_query.field, 1),
                "arguments": builder.members(normalized_query.arguments, 1),
                "filter": builder.filter_node(normalized_query.filter, 1),
                "selections": builder.selections(normalized_query.selections, 1),
                "sort": builder.sort(normalized_query.sort, 1),
                "page": builder.page(normalized_query.page, 1),
            }
        )
        checked = _output(output, b)
        _minimum_request(checked, b)
        return checked

    return v2._trying(body)


@v2._closed_shape(native=True)
def query_artifact(tagged_arguments: Tagged, bounds: Bounds | None = None) -> Result[bytes]:
    """Encode a validated projection as canonical typed artifact bytes."""

    return v2._trying(
        lambda: _material(
            tagged_arguments,
            _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS)),
        )
    )


@v2._closed_shape(native=True)
def decode_query_artifact(artifact_bytes: bytes, bounds: Bounds | None = None) -> Result[JObject]:
    """Decode the closed typed artifact grammar and require exact canonical readback."""

    def body() -> JObject:
        b = _unwrap(coerce_bounds(bounds if bounds is not None else MAXIMUM_BOUNDS))
        if type(artifact_bytes) is not bytes or len(artifact_bytes) > _unwrap(
            bounds_resolve(b, "artifact_bytes")
        ):
            _fail("query projection: artifact input bytes")
        decoded = _unwrap(json_decode(artifact_bytes, b))
        if _unwrap(jcs_encode(decoded, b)) != artifact_bytes:
            _fail("query projection: canonical artifact bytes")
        output = _output(_inverse(decoded, b), b)
        rendered = _material(output, b)
        if rendered != artifact_bytes:
            _fail("query projection: inverse canonical artifact bytes")
        return output

    return v2._trying(body)
