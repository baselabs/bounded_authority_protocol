#!/usr/bin/env python3
"""Build bounded raw-byte tool-call inputs and independent exact outputs.

Never imports native SDK or Elixir verifier code.
Use an absent output directory; a single binary sidecar stores original frames
without making hundreds of throwaway files or decoding malformed input first.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.machinery
import importlib.util
import json
import shutil
from pathlib import Path


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--arrival-reference", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output must be an absent directory")
    ref = load(args.reference, "independent_tool_call_reference")
    reference = ref.load_reference(args.arrival_reference)
    primary = args.schema.read_bytes()
    assert hashlib.sha256(primary).hexdigest() == ref.SCHEMA_SHA
    definitions = json.loads(primary)["$defs"]
    inputs = json.loads(args.inputs.read_bytes())
    assert inputs["source_schema_sha256"] == ref.SCHEMA_SHA
    context = {"artifact_format": ref.FORMAT, "operation": "query", "required_capabilities": [], "transit_metadata_keys": []}
    cases = []
    def add(label, raw, valid, ctx=None, bounds=None):
        cases.append({"id": label, "raw": raw if type(raw) is bytes else raw.encode(), "valid": valid, "context": copy.deepcopy(context if ctx is None else ctx), "bounds": {} if bounds is None else bounds})
    def frame(extra=None, meta=None):
        metadata = {ref.CARRIER: {"grant": "g.g.g", "proof": "p.p.p"}, ref.PROTOCOL: ref.REVISION, ref.CAPABILITIES: {}}
        metadata.update(meta or {})
        params = {"name": "query", "_meta": metadata}
        params.update(extra or {})
        return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}, ensure_ascii=False, separators=(",", ":")).encode()
    for row in inputs["cases"]:
        add(row["id"], row["raw"], row["valid"], row.get("context"))
    for lexeme in [b"3", b"3.0", b"3e0", b"3.5", b"-0.0"]:
        add("canonical-number-" + lexeme.decode(), frame({"arguments": {"x": 0}}).replace(b'"x":0', b'"x":' + lexeme), True)
    good = frame()
    for label, raw in [
        ("duplicate-literal", good.replace(b'"name":"query"', b'"name":"query","name":"query"')),
        ("duplicate-escaped", good.replace(b'"name":"query"', b'"name":"query","na\\u006de":"query"')),
        ("trailing-input", good + b"false"),
        ("lone-surrogate", frame({"arguments": {"x": "sentinel"}}).replace(b"sentinel", b"\\ud800")),
        ("invalid-utf8", frame({"arguments": {"x": "sentinel"}}).replace(b"sentinel", bytes([255]))),
        ("batch", b"[" + good + b"]"),
        ("missing-carrier", frame(meta={ref.CARRIER: None})),
    ]:
        add(label, raw, False)
    for lexeme in [b"1.0", b"1e0", b"-0.0", b"null", b"true"]:
        add("rpc-id-" + lexeme.decode(), good.replace(b'"id":1', b'"id":' + lexeme), False)
    for lexeme in [b"NaN", b"Infinity", b"-Infinity", b"9007199254740992", b"-9007199254740992", b"9007199254740991.1", b"-9007199254740991.1", b"1e9999", b"0." + b"0" * 64]:
        add("numeric-refusal-" + str(len(cases)), frame({"arguments": {"x": 0}}).replace(b'"x":0', b'"x":' + lexeme), False)
    noncharacters = list(range(0xFDD0, 0xFDF0)) + [plane * 65536 + suffix for plane in range(17) for suffix in (0xFFFE, 0xFFFF)]
    transit_context = dict(context, transit_metadata_keys=["com.example/trace"])
    for cp in noncharacters:
        text = chr(cp)
        for location in ("value", "key", "metadata"):
            raw = frame({"arguments": {"value": text}}) if location == "value" else frame({"arguments": {text: "x"}}) if location == "key" else frame(meta={"com.example/trace": text})
            add("noncharacter-" + str(cp) + "-" + location + "-raw", raw, False, transit_context)
            escaped = json.dumps(text, ensure_ascii=True)[1:-1].encode()
            add("noncharacter-" + str(cp) + "-" + location + "-escaped", raw.replace(text.encode(), escaped), False, transit_context)
    for key in ["com.example.mcp/trace", "mcp.example/trace", "modelcontextprotocol.example/trace", "com.mcpish/trace", "mcp/trace", "com.ex-ample2/a-b_c.d9", "com.example/", "trace", "a/b", "com.example2/x", "io.bounded-authority-tools/trace"]:
        ctx = dict(context, transit_metadata_keys=[key])
        add("transit-positive-" + str(len(cases)), frame(meta={key: {"n": None}}), True, ctx)
    for key in ["dev.mcp/trace", "org.modelcontextprotocol.api/trace", "com.mcp.tools/trace", "io.modelcontextprotocol/trace", "1bad.example/x", "com.1example/x", "com.-bad/x", "com.bad-/x", "com..example/x", ".com/x", "com./x", "com.example/_x", "com.example/x_", "com.example/.x", "com.example/x.", "com.example/-x", "com.example/x-", "com.example/a/b", "io.bounded-authority/trace", "progressToken", *sorted(ref.OVERRIDES)]:
        ctx = dict(context, transit_metadata_keys=[key])
        add("transit-unused-refusal-" + str(len(cases)), frame(), False, ctx)
    required = dict(context, required_capabilities=[["sampling", "tools"]])
    add("required-capability-absent", good, False, required)
    add("required-capability-malformed", frame(meta={ref.CAPABILITIES: {"sampling": {"tools": None}}}), False, required)
    add("required-capability-present", frame(meta={ref.CAPABILITIES: {"sampling": {"tools": {}}}}), True, required)
    for value in [None, False, 1, 1.5, "", [], {}]:
        add("custom-capability-terminal-" + str(len(cases)), frame(meta={ref.CAPABILITIES: {"custom": value}}), True, dict(context, required_capabilities=[["custom"]]))
    for field in ["grant", "proof", "requestState"]:
        for size in [8192, 8193]:
            text = "x" * size if field == "requestState" else "a.b." + "x" * (size - 4)
            raw = frame({"requestState": text}) if field == "requestState" else frame(meta={ref.CARRIER: {"grant": text if field == "grant" else "g.g.g", "proof": text if field == "proof" else "p.p.p"}})
            add("carried-" + field + "-" + str(size), raw, size == 8192)
    add("frame-byte-exact", good, True, bounds={"json_bytes": len(good)})
    add("frame-byte-over", good, False, bounds={"json_bytes": len(good) - 1})
    add("compact-tightened", good, False, bounds={"compact_bytes": 1})
    add("compact-segment-exact", good, True, bounds={"encoded_segment_bytes": 1})
    add("compact-segment-over", frame(meta={ref.CARRIER: {"grant": "aa.b.c", "proof": "p.p.p"}}), False, bounds={"encoded_segment_bytes": 1})
    for bad in ["", "a.b", "a..c", "a.b.c.d"]:
        add("compact-shape-" + str(len(cases)), frame(meta={ref.CARRIER: {"grant": bad, "proof": "p.p.p"}}), False)
    add("typed-projection-depth-exact", frame({"arguments": {"x": [1]}}), True, bounds={"depth": 6})
    add("typed-projection-depth-over", frame({"arguments": {"x": [1]}}), False, bounds={"depth": 5})
    short_numeric = frame({"arguments": {"x": 0}}).replace(b'"x":0', b'"x":1e15')
    add("canonical-lexeme-expanded-refusal", short_numeric, False, bounds={"number_lexeme_bytes": 4})
    add("canonical-lexeme-expanded-control", short_numeric, True, bounds={"number_lexeme_bytes": 16})
    dense_numeric = frame({"arguments": {"x": [0]}}).replace(b"[0]", b"[" + b",".join([b"1e15"] * 256) + b"]")
    add("canonical-frame-expanded-refusal", dense_numeric, False, bounds={"json_bytes": len(dense_numeric)})
    add("canonical-frame-expanded-control", dense_numeric, True, bounds={"json_bytes": len(dense_numeric) + 4096})
    for key, value, valid in [
        ("io.modelcontextprotocol/oauth-client-credentials", {}, True),
        ("io.bounded-authority/custom", {}, True),
        ("com.example/custom", {}, True),
        ("plain", {}, False),
        ("com.example/custom", None, False),
        ("com.example/custom", 1.5, False),
    ]:
        add("extension-map-" + str(len(cases)), frame(meta={ref.CAPABILITIES: {"extensions": {key: value}}}), valid)
    add("experimental-unprefixed", frame(meta={ref.CAPABILITIES: {"experimental": {"plain": {}}}}), True)
    for key in ["io.MCP/trace", "io.ModelContextProtocol/trace"]:
        add("exact-case-transit-" + str(len(cases)), frame(meta={key: True}), False, dict(context, transit_metadata_keys=[key]))
    add("ascii-prefix-label", good, False, dict(context, transit_metadata_keys=["com.éxample/trace"]))
    for uri in ["https://example.invalid/root", ""]:
        add("root-file-prefix-" + str(len(cases)), frame({"inputResponses": {"r": {"roots": [{"uri": uri}]}}}), False)
    for value, valid in [("yes", True), (True, True), (1.0, True), (["a", "b"], True), ({}, False), (None, False), (1.5, False), (["a", 1], False)]:
        add("elicit-content-" + str(len(cases)), frame({"inputResponses": {"r": {"action": "accept", "content": {"answer": value}}}}), valid)
    add("elicit-cancel-shape-only", frame({"inputResponses": {"r": {"action": "cancel", "content": {"answer": "yes"}}}}), True)
    for content in [{"type": "resource_link", "name": "", "uri": "x"}, {"type": "resource", "resource": {"uri": "x", "text": "x"}}]:
        add("non-sampling-content-" + str(len(cases)), frame({"inputResponses": {"r": {"role": "assistant", "model": "", "content": content}}}), False)
    for content in [{"type": "tool_use", "id": "", "name": "", "input": {}}, {"type": "tool_result", "toolUseId": "", "content": []}]:
        add("non-result-content-" + str(len(cases)), frame({"inputResponses": {"r": {"role": "assistant", "model": "", "content": {"type": "tool_result", "toolUseId": "", "content": [content]}}}}), False)
    for token in [1.0, -0.0]:
        add("integral-progress-token-" + str(len(cases)), frame(meta={"progressToken": token}), True)
    add("empty-capability-key-segment", frame(meta={ref.CAPABILITIES: {"": True}}), True, dict(context, required_capabilities=[[""]]))
    node_path = ["a"] * 10
    nested = True
    for key in reversed(node_path):
        nested = {key: nested}
    node_context = dict(context, required_capabilities=[node_path, node_path])
    add("raw-node-budget-independent-context-exact", frame(meta={ref.CAPABILITIES: nested}), True, node_context, {"total_nodes": 22})
    add("raw-node-budget-independent-context-over", frame(meta={ref.CAPABILITIES: nested}), False, node_context, {"total_nodes": 21})
    node = reference.NodeJcs()
    pool = bytearray()
    rows = []
    mismatches = []
    try:
        for case in cases:
            try:
                material = ref.prepare(case["raw"], case["context"], case["bounds"], definitions, node, reference)
                valid = True
            except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
                material = None
                valid = False
            if valid != case["valid"]:
                mismatches.append({"id": case["id"], "expected": case["valid"], "actual": valid})
            row = {key: case[key] for key in ("id", "context", "bounds")}
            row.update(raw_offset=len(pool), raw_bytes=len(case["raw"]), expected={"verdict": "valid" if valid else "invalid"})
            if valid:
                row["expected"].update(material)
            rows.append(row)
            pool.extend(case["raw"])
    finally:
        node.close()
    assert not mismatches, json.dumps(mismatches)
    assert len({row["id"] for row in rows}) == len(rows)
    args.output.mkdir(parents=True)
    try:
        files = {"cases.json": (json.dumps({"cases": rows}, ensure_ascii=False, indent=2) + "\n").encode(), "raw-frames.bin": bytes(pool)}
        for name, data in files.items():
            (args.output / name).write_bytes(data)
        index = {"format": "bap-tool-call-artifact/1", "profile": "io.bounded-authority/mcp-tool-call", "revision": "2026-07-28", "case_count": len(rows), "valid_count": sum(row["expected"]["verdict"] == "valid" for row in rows), "source_schema_sha256": ref.SCHEMA_SHA, "files": [{"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in sorted(files.items())]}
        (args.output / "index.json").write_text(json.dumps(index, sort_keys=True, indent=2) + "\n")
    except BaseException:
        shutil.rmtree(args.output)
        raise
    print(json.dumps({"cases": len(rows), "valid": index["valid_count"], "invalid": len(rows) - index["valid_count"], "raw_sidecar_bytes": len(pool), "index_sha256": hashlib.sha256((args.output / "index.json").read_bytes()).hexdigest()}, sort_keys=True))


if __name__ == "__main__":
    main()
