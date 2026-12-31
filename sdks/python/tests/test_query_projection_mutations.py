"""Source-isolated query guards through pytest, with independent bytes and restored control."""

from __future__ import annotations

import functools
import importlib.util
import sys
import types
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from bounded_authority_verifier import Bounds, Err, Ok, _inputs, v2
from bounded_authority_verifier import query_projection as query
from test_query_projection_corpus import _load, _restore, _source, _tagged
from test_query_projection_corpus import (
    test_independent_candidate_cases_and_relations as check_known_answers,
)

# Each exact source target must exist once. A family with two enforcement points changes both;
# removing only a redundant check would not establish a public-behavior mutation.
MUTATIONS = [
    (
        "record_shape",
        [
            (
                "inputs",
                "                if not init_names <= stored <= {f.name for f in fields(annotation)}:",
                "                if False:",
            )
        ],
    ),
    (
        "resource_binding",
        [
            (
                '"resource": builder.string(normalized_query.resource, 1),',
                '"resource": builder.string(normalized_query.field, 1),',
            )
        ],
    ),
    (
        "field_binding",
        [
            (
                '"field": builder.string(normalized_query.field, 1),',
                '"field": builder.string(normalized_query.resource, 1),',
            )
        ],
    ),
    (
        "arguments_binding",
        [
            (
                '"arguments": builder.members(normalized_query.arguments, 1),',
                '"arguments": JObject({}),',
            )
        ],
    ),
    (
        "filter_binding",
        [
            (
                '"filter": builder.filter_node(normalized_query.filter, 1),',
                '"filter": builder.filter_node(("false",), 1),',
            )
        ],
    ),
    (
        "selections_binding",
        [
            (
                '"selections": builder.selections(normalized_query.selections, 1),',
                '"selections": JArray(()),',
            )
        ],
    ),
    (
        "sort_binding",
        [
            (
                '"sort": builder.sort(normalized_query.sort, 1),',
                '"sort": builder.sort(list(reversed(normalized_query.sort)), 1),',
            )
        ],
    ),
    ("page_binding", [('"page": builder.page(normalized_query.page, 1),', '"page": JObject({}),')]),
    (
        "integer_tag",
        [("            return JInt(parts[1])", "            return JFloat(float(parts[1]))")],
    ),
    (
        "float_value_guessing",
        [
            (
                '            if type(source) is not float:\n                _fail("query projection: float source")',
                "            source = float(source)",
            )
        ],
    ),
    (
        "enum_name_required",
        [
            (
                '            if not name.v:\n                _fail("query projection: missing enum name")',
                "            pass",
            )
        ],
    ),
    (
        "unknown_descriptor",
        [
            (
                '        raise _invalid_error("query projection: unknown source descriptor")',
                "        return self.string(parts[1], level)",
            )
        ],
    ),
    (
        "duplicate_object_member",
        [
            (
                '            if name in result:\n                _fail("query projection: duplicate object member")',
                "            pass",
            )
        ],
    ),
    (
        "utf8_collection_order",
        [
            (
                "    return _unwrap(jcs_encode(_unwrap(typed_project(value)), bounds))",
                '    return _unwrap(jcs_encode(_unwrap(typed_project(value)), bounds)).decode("utf-8").encode("utf-16-be")',
            )
        ],
    ),
    (
        "collection_sorting",
        [
            (
                "    keyed = sorted(((_key(value, bounds), value) for value in values), key=lambda item: item[0])",
                "    keyed = [(_key(value, bounds), value) for value in values]",
            )
        ],
    ),
    ("set_deduplication", [("        if not unique or material != previous:", "        if True:")]),
    (
        "boolean_duplicate_retention",
        [("        if not unique or material != previous:", "        if material != previous:")],
    ),
    (
        "truth_arity",
        [
            (
                '        if operator in ("true", "false"):\n            _arity(parts, 1)',
                '        if operator in ("true", "false"):\n            pass',
            )
        ],
    ),
    (
        "null_predicate",
        [
            (
                '            if operator in ("eq", "ne") and isinstance(operand, JNull):',
                "            if False:",
            ),
            (
                '        if operator in (b"eq", b"ne") and isinstance(parts[2], JNull):',
                "        if False:",
            ),
        ],
    ),
    (
        "unknown_operator",
        [
            (
                '        raise _invalid_error("query projection: unknown filter operator")',
                '        return JArray((self.string("true", level + 1),))',
            )
        ],
    ),
    (
        "sort_precedence",
        [
            (
                "        return JArray(tuple(pairs))",
                "        return JArray(tuple(sorted(pairs, key=lambda value: _key(value, self.bounds))))",
            )
        ],
    ),
    (
        "repeated_sort_path",
        [
            ("            if key in paths:", "            if False:"),
            (
                '        if key in seen or _string(parts[1]).v not in (b"asc", b"desc"):',
                '        if _string(parts[1]).v not in (b"asc", b"desc"):',
            ),
        ],
    ),
    ("minimum_request_preflight", [('    _request_jcs("_", value, bounds)', "    pass")]),
    (
        "project_artifact_separation",
        [("        _minimum_request(checked, b)", "        _material(checked, b)")],
    ),
    (
        "output_seven_members",
        [
            (
                "    if not isinstance(value, JObject) or frozenset(value.v) != _FIELDS:",
                "    if not isinstance(value, JObject):",
            )
        ],
    ),
    (
        "output_collection_order",
        [
            (
                "        if previous is not None and (current < previous or unique and current == previous):",
                "        if False:",
            )
        ],
    ),
    (
        "canonical_readback",
        [
            (
                "    restored = _output(_inverse(_unwrap(json_decode(encoded, bounds)), bounds), bounds)",
                "    restored = projected",
            )
        ],
    ),
    (
        "artifact_byte_bound",
        [
            (
                '        _unwrap(bounds_resolve(bounds, "json_bytes")),\n        _unwrap(bounds_resolve(bounds, "artifact_bytes")),',
                '        _unwrap(bounds_resolve(bounds, "json_bytes")),\n        _unwrap(bounds_resolve(bounds, "json_bytes")),',
            )
        ],
    ),
    (
        "json_byte_bound",
        [
            (
                '        _unwrap(bounds_resolve(bounds, "json_bytes")),\n        _unwrap(bounds_resolve(bounds, "artifact_bytes")),',
                '        _unwrap(bounds_resolve(bounds, "artifact_bytes")),\n        _unwrap(bounds_resolve(bounds, "artifact_bytes")),',
            ),
            (
                "    restored = _output(_inverse(_unwrap(json_decode(encoded, bounds)), bounds), bounds)",
                "    restored = _output(_inverse(_unwrap(json_decode(encoded, MAXIMUM_BOUNDS)), bounds), bounds)",
            ),
        ],
    ),
    (
        "decode_canonical_bytes_and_rerender",
        [
            ("        if _unwrap(jcs_encode(decoded, b)) != artifact_bytes:", "        if False:"),
            ("        if rendered != artifact_bytes:", "        if False:"),
        ],
    ),
    (
        "inverse_integer_and_rerender",
        [
            (
                '    if kind == b"integer" and isinstance(payload, JInt):',
                '    if kind == b"integer" and isinstance(payload, (JInt, JFloat)):',
            ),
            ("        if rendered != artifact_bytes:", "        if False:"),
        ],
    ),
    (
        "inverse_float_integer_payload",
        [
            (
                '    if kind == b"float" and isinstance(payload, (JInt, JFloat)):',
                '    if kind == b"float" and isinstance(payload, JFloat):',
            )
        ],
    ),
    (
        "inverse_unknown_and_rerender",
        [
            (
                '    raise _invalid_error("query projection: closed typed token")',
                "    return JNull()",
            ),
            ("        if rendered != artifact_bytes:", "        if False:"),
        ],
    ),
]


@contextmanager
def mutant(name: str, edits: list[tuple[str, str] | tuple[str, str, str]]) -> Any:
    inputs_name = f"_query_inputs_{name}"
    runtime_name = f"_query_runtime_{name}"
    created = []
    try:
        for original, short_name, role in (
            (_inputs, inputs_name, "inputs"),
            (v2, runtime_name, "runtime"),
            (query, f"_query_projection_{name}", "query"),
        ):
            source = Path(str(original.__file__)).read_text()
            for edit in edits:
                owner, needle, replacement = ("query", *edit) if len(edit) == 2 else edit
                if owner != role:
                    continue
                assert source.count(needle) == 1, (name, role, source.count(needle), needle)
                source = source.replace(needle, replacement, 1)
            source = source.replace(
                "from ._inputs import _normalize_arg", f"from .{inputs_name} import _normalize_arg"
            ).replace(
                "from . import detached_artifact, v2",
                f"from . import detached_artifact\nfrom . import {runtime_name} as v2",
            )
            module_name = f"bounded_authority_verifier.{short_name}"
            module = types.ModuleType(module_name)
            module.__package__ = "bounded_authority_verifier"
            module.__file__ = str(original.__file__)
            module.__spec__ = importlib.util.spec_from_loader(module_name, loader=None)
            sys.modules[module_name] = module
            created.append(module_name)
            exec(compile(source, f"<query-projection:{name}:{role}>", "exec"), module.__dict__)
        yield module
    finally:
        for module_name in reversed(created):
            sys.modules.pop(module_name, None)


def observed_result(callback: Any, *arguments: Any) -> tuple[Any, ...]:
    try:
        result = callback(*arguments)
    except Exception as error:
        return ("raised", type(error).__name__)
    if isinstance(result, Err):
        return ("invalid", str(result.error), hasattr(result, "value"))
    assert isinstance(result, Ok)
    return ("valid", result.value)


def observations(module: Any) -> list[tuple[str, tuple[Any, ...]]]:
    cases, _relations = _load()
    rows = []
    for case in cases:
        if case["expected"]["verdict"] == "construction_refusal":
            continue  # Public Bounds constructor was executed by the independent prerequisite.
        original = _restore(case)
        bounds = Bounds(case["bounds"])
        if case["surface"] == "project":
            try:
                source = _source(original, module)
            except TypeError:
                continue  # Exact DTO constructor refusals are likewise an independent prerequisite.
            result = observed_result(module.project_query, source, bounds)
        elif case["surface"] == "artifact":
            output = _tagged(original["runtime_algebra"], pairs=True)
            result = observed_result(module.query_artifact, output, bounds)
        else:
            received = bytes.fromhex(original["raw_hex"])
            result = observed_result(module.decode_query_artifact, received, bounds)
        rows.append((case["id"] + ":" + case["surface"], result))
        if result[0] == "valid" and case["surface"] in {"project", "decode"}:
            output = result[1]
            encoded = observed_result(module.query_artifact, output, bounds)
            rows.append((case["id"] + ":artifact_followup", encoded))
            if encoded[0] == "valid":
                rows.append(
                    (
                        case["id"] + ":decode_followup",
                        observed_result(module.decode_query_artifact, encoded[1], bounds),
                    )
                )
    source = _source(_restore(cases[0]), module)
    object.__setattr__(source, "extra", None)
    rows.append(("native_extra_member", observed_result(module.project_query, source)))
    return rows


@functools.lru_cache(maxsize=1)
def baseline() -> list[tuple[str, tuple[Any, ...]]]:
    check_known_answers()  # Independent known answers are required before mutation claims.
    return observations(query)


def test_query_mutation_unchanged_control_and_restoration() -> None:
    with mutant("control", []) as control:
        assert observations(control) == baseline()
    assert observations(query) == baseline()


@pytest.mark.parametrize("name,edits", MUTATIONS, ids=[row[0] for row in MUTATIONS])
def test_query_projection_guard_mutations(
    name: str, edits: list[tuple[str, str] | tuple[str, str, str]]
) -> None:
    with mutant(name, edits) as changed:
        actual = observations(changed)
    expected = baseline()
    assert actual != expected, name
    actual_by_id = dict(actual)
    witnesses = [case_id for case_id, value in expected if actual_by_id.get(case_id) != value]
    assert witnesses, name
    required = {
        "decode_canonical_bytes_and_rerender": "leading-space:decode",
        "inverse_integer_and_rerender": "integer-canonical-fraction-lexeme:decode",
        "inverse_unknown_and_rerender": "unknown-tag:decode",
    }
    if name in required:
        witness = required[name]
        assert witness in witnesses
    elif name == "json_byte_bound":
        witness = "pure-project-json-byte-bound:artifact_followup"
        assert witness in witnesses  # Isolate JSONBytes from other same-bounds readback refusals.
    else:
        witness = witnesses[0]
    print(f"query mutation {name}: counterexample={witness}")
