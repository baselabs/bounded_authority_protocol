import hashlib
import json

from bounded_authority_verifier import query_projection as qp
from bounded_authority_verifier import tool_call_artifact as tool
from bounded_authority_verifier.base64url import base64url_encode
from bounded_authority_verifier.bounds import MAXIMUM_BOUNDS
from bounded_authority_verifier.digest import request_digest_v2, typed_project
from bounded_authority_verifier.error import _unwrap
from bounded_authority_verifier.jcs import jcs_encode
from bounded_authority_verifier.json_alg import JObject, JString, json_decode
from corpus_support import ROOT as CORPUS_ROOT

ROOT = CORPUS_ROOT / "application-profiles/cross-surface"


def test_cross_surface_corpus():
    assert (
        hashlib.sha256((ROOT / "index.json").read_bytes()).hexdigest()
        == "baa6781e998df339b4cdec5dee302e1719a7d6c5f2560254ccaced3e12783a57"
    )
    index = json.loads((ROOT / "index.json").read_bytes())
    for entry in index["files"]:
        assert hashlib.sha256((ROOT / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]
    rows = json.loads((ROOT / "cases.json").read_bytes())
    for row in rows:
        raw = _unwrap(json_decode(row["route"]["body_json"].encode()))
        route = JObject(
            {**raw.v["input"].v, "document": raw.v["document"], "selections": raw.v["fields"]}
        )
        context = tool.ToolCallContext(
            "io.bounded-authority/mcp-tool-call", row["operation"], [], []
        )
        prepared = tool.prepare_tool_call(row["tool_call"]["raw"].encode(), context)
        assert prepared.is_ok, row["id"]
        query = row["registered_document"]["query"]
        arguments = [
            (name, ("enum" if v["kind"] == "enumeration" else v["kind"], v["value"]))
            for name, v in query["arguments"]
        ]
        source = qp.NormalizedQuery(
            query["resource"],
            query["field"],
            arguments,
            query_filter(query["filter"]),
            query["selections"],
            [],
            {},
        )
        result = qp.project_query(source)
        assert result.is_ok, row["id"]
        name = row["registered_document"]["argument"]
        registered = JObject(
            {
                name: result.value.v["arguments"].v[name],
                "document": JString(row["registered_document"]["identity"].encode()),
                "selections": result.value.v["selections"],
            }
        )
        expected = _unwrap(
            json_decode(json.dumps(row["canonical_typed"], separators=(",", ":")).encode())
        )
        for value in [route, prepared.value.cast_arguments, registered]:
            assert _unwrap(jcs_encode(_unwrap(typed_project(value)))) == _unwrap(
                jcs_encode(expected)
            ), row["id"]
            assert (
                _unwrap(
                    base64url_encode(
                        _unwrap(request_digest_v2(row["operation"], value, MAXIMUM_BOUNDS))
                    )
                ).decode()
                == row["request_digest"]
            ), row["id"]
    assert rows[1]["registered_document"]["identity"] == rows[-1]["registered_document"]["identity"]
    assert rows[1]["request_digest"] != rows[-1]["request_digest"]


def query_filter(node):
    if node[0] in ("and", "or"):
        return [node[0], [query_filter(c) for c in node[1]]]
    if len(node) == 1:
        return node
    descriptor = node[2]
    return [
        node[0],
        node[1],
        (
            "enum" if descriptor["kind"] == "enumeration" else descriptor["kind"],
            descriptor["value"],
        ),
    ]
