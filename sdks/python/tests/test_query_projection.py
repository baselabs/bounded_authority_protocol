"""Constructed query-table inputs, not engine/coercion acceptance evidence."""

from __future__ import annotations

import itertools
import json
import sys
from dataclasses import fields, replace
from typing import Any

import pytest

from bounded_authority_verifier import (
    Bounds,
    Err,
    InvalidError,
    JArray,
    JFloat,
    JInt,
    JNull,
    JObject,
    JString,
    jcs_encode,
    json_decode,
    request_digest_v2,
    typed_project,
    v2,
)
from bounded_authority_verifier import detached_artifact as artifact
from bounded_authority_verifier import query_projection as query
from bounded_authority_verifier.error import _unwrap
from test_detached_artifact import unwrap
from test_recovery_fingerprint import make_arrival, renew

MAXIMUM = 9007199254740991


def model(**changes: Any) -> Any:
    values = {
        "resource": "documents",
        "field": "read",
        "arguments": (),
        "filter": ("true",),
        "selections": (),
        "sort": (),
        "page": {},
    }
    values.update(changes)
    return query.NormalizedQuery(**values)


def projected(**changes: Any) -> JObject:
    return unwrap(query.project_query(model(**changes)))


def wire(**changes: Any) -> bytes:
    return unwrap(query.query_artifact(projected(**changes)))


def closed(result: Any) -> None:
    assert isinstance(result, Err)
    assert str(result.error) == "invalid"
    assert not hasattr(result, "value")


def text(value: str) -> JString:
    return JString(value.encode("utf-8"))


def test_decode_rerenders_with_the_actual_material_owner_once() -> None:
    output = projected()
    encoded = unwrap(query.query_artifact(output))

    def observed(operation: Any) -> tuple[Any, dict[str, int]]:
        counts = {"material": 0, "minimum_request": 0}

        def trace(frame: Any, event: str, _argument: Any) -> None:
            if event == "call":
                if frame.f_code is query._material.__code__:
                    counts["material"] += 1
                elif frame.f_code is query._minimum_request.__code__:
                    counts["minimum_request"] += 1

        previous = sys.getprofile()
        try:
            sys.setprofile(trace)
            result = operation()
        finally:
            sys.setprofile(previous)
        return result, counts

    positive, positive_calls = observed(lambda: query.query_artifact(output))
    assert unwrap(positive) == encoded
    assert positive_calls == {"material": 1, "minimum_request": 1}
    decoded, decode_calls = observed(lambda: query.decode_query_artifact(encoded))
    assert unwrap(decoded) == output
    assert decode_calls == {"material": 1, "minimum_request": 1}


def test_exact_seven_members_and_explicit_empty_collections() -> None:
    normalized = model()
    assert {field.name for field in fields(normalized)} == {
        "resource",
        "field",
        "arguments",
        "filter",
        "selections",
        "sort",
        "page",
    }
    output = unwrap(query.project_query(normalized))
    assert output == JObject(
        {
            "resource": text("documents"),
            "field": text("read"),
            "arguments": JObject({}),
            "filter": JArray((text("true"),)),
            "selections": JArray(()),
            "sort": JArray(()),
            "page": JObject({}),
        }
    )
    expected = (
        b'["object",{"arguments":["object",{}],"field":["string","read"],'
        b'"filter":["array",[["string","true"]]],"page":["object",{}],'
        b'"resource":["string","documents"],"selections":["array",[]],"sort":["array",[]]}]'
    )
    assert unwrap(query.query_artifact(output)) == expected
    assert unwrap(query.decode_query_artifact(expected)) == output
    assert query.QUERY_PROJECTION_FORMAT == "io.bounded-authority/query-projection"
    assert repr(normalized) == "NormalizedQuery(redacted)"
    assert not hasattr(normalized, "authorization")


def test_source_descriptor_wins_over_numeric_value_and_enum_internal_representation() -> None:
    item_list = ("list", (("integer", 1), ("float", 1.0)))
    nested_object = ("object", (("items", item_list),))
    values = (
        ("integer", ("integer", 3)),
        ("float_native", ("float", 3.0)),
        ("float_coerced", ("float", 3.0)),
        ("enum", ("enum", "APPROVED")),
        ("id", ("string", "003")),
        ("explicit_null", ("null",)),
        ("Boolean", ("boolean", False)),
        ("nested", nested_object),
    )
    output = projected(arguments=values)
    args = output.v["arguments"].v
    assert args["integer"] == JInt(3)
    assert args["float_native"] == args["float_coerced"] == JFloat(3.0)
    assert args["enum"] == text("APPROVED")
    assert args["id"] == text("003")
    assert args["explicit_null"] == JNull()
    integer = projected(arguments=(("value", ("integer", 3)),))
    floating = projected(arguments=(("value", ("float", 3.0)),))
    assert _unwrap(request_digest_v2("process", integer)) != _unwrap(
        request_digest_v2("process", floating)
    )
    assert wire(arguments=(("value", ("integer", 3)),)) != wire(
        arguments=(("value", ("float", 3.0)),)
    )
    # These are explicit source-descriptor tests. No constructed input is labeled engine output.
    for descriptor in (
        ("enum", 7),
        ("enum",),
        ("enum", ""),
        ("integer", 3.0),
        ("float", 3),
        ("float", True),
        ("boolean", 1),
        ("string", 3),
        ("id", 3),
        ("default", "unresolved"),
        ("custom", object()),
    ):
        closed(query.project_query(model(arguments=(("value", descriptor),))))


def test_omission_null_defaults_and_exact_string_bytes_are_distinct_table_inputs() -> None:
    omitted = wire()
    explicit = wire(arguments=(("value", ("null",)),))
    defaulted = wire(arguments=(("value", ("integer", 7)),))
    assert len({omitted, explicit, defaulted}) == 3
    output = projected(arguments=(("value", ("string", " e\u0301\x00 ")),))
    assert output.v["arguments"].v["value"] == text(" e\u0301\x00 ")
    assert wire(arguments=(("value", ("string", "é")),)) != wire(
        arguments=(("value", ("string", "e\u0301")),)
    )


def test_unordered_collections_use_unsigned_typed_jcs_bytes_and_keep_numeric_tags() -> None:
    paths = (("\ue000",), ("\U0001f600",), ("ordinary",))
    leaves = (("eq", ("a",), ("integer", 3)), ("eq", ("a",), ("float", 3.0)), ("is_null", ("b",)))
    values = (("integer", 3), ("float", 3.0), ("string", "\ue000"))
    for operator in ("and", "or"):
        baseline = wire(selections=paths, filter=(operator, leaves))
        for selected in itertools.permutations(paths):
            for children in itertools.permutations(leaves):
                assert (
                    wire(selections=selected + selected[:1], filter=(operator, children))
                    == baseline
                )
    for members in itertools.permutations(values):
        assert wire(filter=("in", ("a",), members + members[:1])) == wire(
            filter=("in", ("a",), values)
        )
    output = projected(selections=(("\U0001f600",), ("\ue000",)))
    assert output.v["selections"] == JArray(
        (JArray((text("\ue000"),)), JArray((text("\U0001f600"),)))
    )
    unicode_members = (
        projected(filter=("in", ("a",), (("string", "\U0001f600"), ("string", "\ue000"))))
        .v["filter"]
        .v[2]
    )
    assert unicode_members == JArray((text("\ue000"), text("\U0001f600")))
    unicode_children = (
        projected(
            filter=(
                "and",
                (
                    ("eq", ("a",), ("string", "\U0001f600")),
                    ("eq", ("a",), ("string", "\ue000")),
                ),
            )
        )
        .v["filter"]
        .v[1]
        .v
    )
    assert unicode_children[0].v[2] == text("\ue000")
    assert unicode_children[1].v[2] == text("\U0001f600")
    operands = projected(filter=("in", ("a",), (("integer", 3), ("float", 3.0)))).v["filter"].v[2]
    assert len(operands.v) == 2
    assert operands.v == tuple(
        sorted(operands.v, key=lambda value: _unwrap(jcs_encode(_unwrap(typed_project(value)))))
    )


def test_filter_grouping_duplicate_policy_arity_and_null_encoding() -> None:
    leaf = ("eq", ("a",), ("integer", 3))
    once = projected(filter=("and", (leaf,))).v["filter"]
    twice = projected(filter=("and", (leaf, leaf))).v["filter"]
    assert len(once.v[1].v) == 1 and len(twice.v[1].v) == 2
    grouped = wire(filter=("and", (("and", (leaf,)), leaf)))
    flat = wire(filter=("and", (leaf, leaf)))
    assert grouped != flat
    for operator in ("eq", "ne", "lt", "lte", "gt", "gte"):
        unwrap(query.project_query(model(filter=(operator, ("a",), ("integer", 3)))))
    for node in (("false",), ("not", ("is_null", ("a",))), ("or", (leaf, leaf))):
        unwrap(query.project_query(model(filter=node)))
    for node in (
        (),
        ("unknown",),
        ("and", ()),
        ("or", ()),
        ("not",),
        ("not", leaf, leaf),
        ("eq", ("a",)),
        ("eq", ("a",), ("null",)),
        ("ne", ("a",), ("null",)),
        ("in", ("a",), ()),
        ("is_null", ("a",), ("integer", 1)),
    ):
        closed(query.project_query(model(filter=node)))


def test_sort_precedence_and_typed_page_members_are_bound() -> None:
    first = (("a",), "asc")
    second = (("b",), "desc")
    assert wire(sort=(first, second)) != wire(sort=(second, first))
    closed(query.project_query(model(sort=(first, first))))
    for bad in ("ASC", "", None, 1):
        closed(query.project_query(model(sort=((("a",), bad),))))
    for page in ({}, {"limit": 0}, {"offset": 0}, {"limit": 1, "offset": 2}):
        unwrap(query.project_query(model(page=page)))
    assert (
        len(
            {
                wire(page={}),
                wire(page={"limit": 0}),
                wire(page={"offset": 0}),
                wire(page={"limit": 1}),
                wire(page={"offset": 1}),
            }
        )
        == 5
    )
    for page in (
        {"limit": -1},
        {"offset": -1},
        {"limit": 1.0},
        {"offset": True},
        {"limit": "1"},
        {"cursor": "opaque"},
        {"limit": MAXIMUM + 1},
    ):
        closed(query.project_query(model(page=page)))


@pytest.mark.parametrize(
    "changes",
    [
        {"resource": "other"},
        {"field": "other"},
        {"arguments": (("x", ("integer", 1)),)},
        {"filter": ("false",)},
        {"selections": (("x",),)},
        {"sort": ((("x",), "asc"),)},
        {"page": {"offset": 1}},
    ],
)
def test_each_normalized_member_is_bound(changes: dict[str, Any]) -> None:
    baseline = projected()
    changed = projected(**changes)
    assert unwrap(query.query_artifact(baseline)) != unwrap(query.query_artifact(changed))
    assert _unwrap(request_digest_v2("process", baseline)) != _unwrap(
        request_digest_v2("process", changed)
    )


def test_value_names_and_paths_use_string_bound_not_identifier_or_key_grammar() -> None:
    output = projected(
        resource=" opaque resource:", field="field identity", selections=(("x" * 129,),)
    )
    assert output.v["resource"] == text(" opaque resource:")
    unwrap(query.project_query(model(selections=(("x" * 129,),)), Bounds({"key_bytes": 10})))
    closed(query.project_query(model(selections=(("x" * 129,),)), Bounds({"string_bytes": 128})))


@pytest.mark.parametrize("kind", ["integer", "float"])
@pytest.mark.parametrize("sign", [-1, 1])
def test_symmetric_numeric_boundaries(kind: str, sign: int) -> None:
    value = sign * MAXIMUM
    payload = value if kind == "integer" else float(value)
    output = projected(arguments=(("value", (kind, payload)),))
    material = unwrap(query.query_artifact(output))
    unwrap(query.decode_query_artifact(material))
    outside = sign * (MAXIMUM + 1)
    payload = outside if kind == "integer" else float(outside)
    closed(query.project_query(model(arguments=(("value", (kind, payload)),))))
    for small in (sign * 10, sign * 11):
        payload = small if kind == "integer" else float(small)
        result = query.project_query(
            model(arguments=(("value", (kind, payload)),)), Bounds({f"{kind}_magnitude": 10})
        )
        if abs(small) == 10:
            unwrap(result)
        else:
            closed(result)


def test_malformed_shapes_duplicate_names_paths_and_nonfinite_values_close() -> None:
    duplicate_object = ("object", (("a", ("null",)), ("a", ("null",))))
    for arguments in (
        (("x", ("integer", 1)), ("x", ("integer", 2))),
        (("x", duplicate_object),),
        (("x", ("float", float("inf"))),),
        (("x", ("float", float("-inf"))),),
        (("x", ("float", float("nan"))),),
        (("x", ("string", "\ud800")),),
        {"x": ("integer", 1)},
        (("x", ("null", 0)),),
    ):
        closed(query.project_query(model(arguments=arguments)))
    for path in ((), ("",), (1,), "a", (None,), ("x" * 8193,)):
        closed(query.project_query(model(selections=(path,))))
        closed(query.project_query(model(filter=("is_null", path))))
    extra = model()
    object.__setattr__(extra, "alias", "presentation")
    closed(query.project_query(extra))
    missing = object.__new__(query.NormalizedQuery)
    closed(query.project_query(missing))
    closed(query.project_query({"resource": "documents"}))
    closed(query.project_query(model(resource="\ud800")))
    for value in (None, bytearray(b"[]"), "[]"):
        closed(query.decode_query_artifact(value))


def test_transformed_bounds_and_same_bounds_artifact_readback() -> None:
    output = projected(arguments=(("x", ("float", 3.0)),))
    # Integral Float encoding uses a bare integer lexeme; same-bounds readback still applies.
    reduced_integer = Bounds({"integer_magnitude": 1})
    pure_projection = unwrap(
        query.project_query(model(arguments=(("x", ("float", 3.0)),)), reduced_integer)
    )
    assert pure_projection.v["arguments"].v["x"] == JFloat(3.0)
    closed(query.query_artifact(pure_projection, reduced_integer))
    material = unwrap(query.query_artifact(output))
    closed(query.decode_query_artifact(material, reduced_integer))
    for limit in ("artifact_bytes", "json_bytes"):
        tight = Bounds({limit: 1})
        unwrap(query.project_query(model(), tight))
        closed(query.query_artifact(projected(), tight))
    for limit in ("json_bytes", "artifact_bytes"):
        unwrap(query.query_artifact(output, Bounds({limit: len(material)})))
        closed(query.query_artifact(output, Bounds({limit: len(material) - 1})))
    closed(query.project_query(model(selections=(("a",),) * 257)))
    closed(query.project_query(model(arguments=tuple((str(i), ("null",)) for i in range(65)))))
    closed(query.project_query(model(arguments=(("x", ("list", (("null",),) * 257)),))))
    # Raw decoded query fits this ceiling; its recursive tag form does not.
    closed(query.project_query(model(), Bounds({"depth": 4})))
    closed(query.project_query(model(), Bounds({"total_nodes": 28})))
    unwrap(query.project_query(model(), Bounds({"total_nodes": 29})))


def test_typed_inverse_is_closed_canonical_and_not_the_tool_call_projection() -> None:
    output = projected(arguments=(("value", ("float", 3.0)),))
    material = unwrap(query.query_artifact(output))
    assert b'["float",3]' in material
    restored = unwrap(query.decode_query_artifact(material))
    assert restored.v["arguments"].v["value"] == JFloat(3.0)
    assert unwrap(query.query_artifact(restored)) == material
    negative_zero = wire(arguments=(("value", ("float", -0.0)),))
    positive_zero = wire(arguments=(("value", ("float", 0.0)),))
    assert negative_zero == positive_zero
    for encoded in (
        material + b" ",
        b" " + material,
        material.replace(b'["float",3]', b'["integer",3.0]'),
        material.replace(b'["float",3]', b'["integer",3.5]'),
        material.replace(b'["float",3]', b'["float",3,0]'),
        material.replace(b'["float",3]', b'["enum","NAME"]'),
        material.replace(b'["float",3]', b'["unknown",3]'),
        material.replace(b'["float",3]', b'["float",true]'),
    ):
        closed(query.decode_query_artifact(encoded))
    bad_page = replace_tagged(output, "page", JObject({"limit": JFloat(1.0)}))
    closed(query.query_artifact(bad_page))
    closed(query.decode_query_artifact(_unwrap(jcs_encode(_unwrap(typed_project(bad_page))))))
    unsorted = replace_tagged(
        output, "selections", JArray((JArray((text("z"),)), JArray((text("a"),))))
    )
    closed(query.query_artifact(unsorted))
    closed(query.decode_query_artifact(_unwrap(jcs_encode(_unwrap(typed_project(unsorted))))))


def replace_tagged(value: JObject, name: str, member: Any) -> JObject:
    return JObject({**value.v, name: member})


@pytest.mark.parametrize(
    "source,token,bad",
    [
        (("null",), b'["null"]', b'["null",0]'),
        (("boolean", False), b'["boolean",false]', b'["boolean",0]'),
        (("integer", 3), b'["integer",3]', b'["integer",3.5]'),
        (("float", 3.0), b'["float",3]', b'["float","3"]'),
        (("string", "x"), b'["string","x"]', b'["string",1]'),
        (("list", ()), b'["array",[]]', b'["array",{}]'),
        (("object", ()), b'["object",{}]', b'["object",[]]'),
    ],
)
def test_each_inverse_token_payload_is_closed(source: Any, token: bytes, bad: bytes) -> None:
    material = wire(arguments=(("value", source),))
    prefix = b'"value":'
    assert material.count(prefix + token) == 1
    closed(query.decode_query_artifact(material.replace(prefix + token, prefix + bad, 1)))


def test_generated_boolean_nesting_has_a_real_typed_boundary() -> None:
    # Discover the first typed-nesting refusal using real finite source values.
    for operator in ("and", "or"):
        node: Any = ("true",)
        last = -1
        for level in range(33):
            result = query.project_query(model(filter=node))
            if isinstance(result, Err):
                assert level == last + 1 and last >= 0
                break
            projected_value = unwrap(result)
            material = unwrap(query.query_artifact(projected_value))
            assert unwrap(query.decode_query_artifact(material)) == projected_value
            _unwrap(request_digest_v2("process", projected_value))
            last = level
            node = (operator, (node,))
        else:
            raise AssertionError("bounded typed nesting never refused")


def test_selector_reachability_and_actual_detached_signature_binding() -> None:
    nested = ("object", (("amount", ("integer", 7)),))
    output = projected(arguments=(("nested", nested),), page={"limit": 10})
    selectors = [
        {"kind": "equals", "path": ["resource"], "value": "documents"},
        {"kind": "equals", "path": ["field"], "value": "read"},
        {"kind": "lte", "path": ["arguments", "nested", "amount"], "value": 7},
        {"kind": "lte", "path": ["page", "limit"], "value": 10},
    ]
    for selected in selectors:
        selector = _unwrap(v2.parse_selector(_unwrap(json_decode(json.dumps(selected).encode()))))
        assert _unwrap(v2.selector_matches(selector, output))
    unreachable = _unwrap(
        v2.parse_selector(
            _unwrap(json_decode(b'{"kind":"equals","path":["filter","0"],"value":"true"}'))
        )
    )
    assert not _unwrap(v2.selector_matches(unreachable, output))
    encoded = unwrap(query.query_artifact(output))
    digest = unwrap(artifact.artifact_digest(encoded))
    arrival = make_arrival()
    values = {
        "cast_arguments": output,
        "artifact_digest": digest,
        "artifact_format": query.QUERY_PROJECTION_FORMAT,
    }
    signed = renew(arrival, proof_changes=values, expected_changes=values)
    received = unwrap(query.decode_query_artifact(encoded))
    verified = unwrap(
        artifact.check_envelope(
            signed.grant, signed.wire, replace(signed.expected, cast_arguments=received)
        )
    )
    assert verified.authorization == "not_evaluated"
    assert verified.request_hash == _unwrap(request_digest_v2("process", received))
    different_nested = ("object", (("amount", ("integer", 8)),))
    different = projected(arguments=(("nested", different_nested),), page={"limit": 10})
    closed(
        artifact.check_envelope(
            signed.grant, signed.wire, replace(signed.expected, cast_arguments=different)
        )
    )
    with pytest.raises(InvalidError):
        _unwrap(request_digest_v2("process", output, Bounds({"operation_bytes": 1})))
    # Necessary minimal-operation preflight is not full acceptance of the host's operation.
    unwrap(query.project_query(model(), Bounds({"operation_bytes": 1})))
