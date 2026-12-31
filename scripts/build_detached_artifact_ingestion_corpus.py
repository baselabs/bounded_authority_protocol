#!/usr/bin/env python3
"""Regenerate ingestion known answers over the saved, real signed arrival inputs.

Only input records and provenance come from the saved snapshot. Every valid field,
frame, preimage, output, and omission is re-encoded by the standalone reference.
The eight Recovery files and their signatures remain unchanged.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
import detached_artifact_ingestion_reference as reference

ROOT = Path(__file__).resolve().parents[1]
INDEX_SHA256 = "160a372af4bcf4c126727ad8d92468b7d519ad88d9709350c9216c303377305f"


def encoded_material(value):
    if type(value) is list:
        return [encoded_material(member) for member in value]
    if type(value) is not dict:
        return value
    result = {}
    for key, member in value.items():
        if key.endswith("_hex") and key not in {
            "digest_hex", "mutated_digest_hex", "length_prefix_hex", "tag_hex"
        }:
            result[key + "_chunks"] = [member[i:i + 4096] for i in range(0, len(member), 4096)] or [""]
        else:
            result[key] = encoded_material(member)
    return result


def ordered_like(template, generated):
    # JSON member order is not a cryptographic input, but preserve the published file bytes.
    if type(template) is dict:
        reference.need(type(generated) is dict and set(template) == set(generated), "generated material keys")
        return {key: ordered_like(value, generated[key]) for key, value in template.items()}
    if type(template) is list:
        reference.need(type(generated) is list and len(template) == len(generated), "generated material sequence")
        return [ordered_like(a, b) for a, b in zip(template, generated, strict=True)]
    reference.need(reference.typed_equal(template, generated), "independent generated material value")
    return generated


def serialized(value):
    raw = (json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
    reference.metadata(raw)
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--index", type=Path, default=ROOT / "priv/conformance/application-profiles/detached-artifact-digests/index.json")
    parser.add_argument("--index-sha256", default=INDEX_SHA256)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error("output must be a new absent directory")
    roster = ROOT / "conformance/generators/detached-artifact-ingestion-inputs.json"
    index, families, files = reference.inputs(args.index, args.index_sha256, roster)
    generated = {name: raw for name, (raw, _) in files.items()}
    cases = {}
    valid = invalid = raw_cases = 0
    for name in families["case_files"]:
        rows = copy.deepcopy(files[name][1])
        for case in rows:
            reference.need(case["id"] not in cases, "unique input case ID")
            cases[case["id"]] = case
            if "surface" in case:
                reference.need(case["surface"] == "json_boundary_before_ingestion", "raw boundary")
                try:
                    reference.metadata(reference.un64(case["raw_json_base64url"]))
                except ValueError:
                    reference.need(case["expected"]["verdict"] == "invalid", "raw refusal")
                    raw_cases += 1
                    continue
                raise ValueError("raw duplicate JSON accepted")
            value = reference.restore(case)
            try:
                material = reference.material(value["facts"], value["record"], value["bounds"])
            except reference.InvalidInput:
                reference.need(case["expected"]["verdict"] == "invalid", "independent refusal")
                invalid += 1
            else:
                reference.need(case["expected"]["verdict"] == "valid", "independent valid input")
                case["expected"]["material"] = ordered_like(case["expected"]["material"], encoded_material(material))
                valid += 1
        generated[name] = serialized(rows)
    omissions = 0
    for name in families["encoder_control_files"]:
        rows = copy.deepcopy(files[name][1])
        for control in rows:
            case = cases[control["case_id"]]
            value = reference.restore(case)
            material = reference.material(value["facts"], value["record"], value["bounds"],
                                          omit=reference.ORDER.index(control["field"]))
            updates = encoded_material({"mutated_facts_bytes_hex": material["facts_bytes_hex"],
                "mutated_preimage_hex": material["preimage_hex"], "mutated_digest_hex": material["digest_hex"]})
            for key, value in updates.items():
                control[key] = ordered_like(control[key], value)
            omissions += 1
        generated[name] = serialized(rows)
    reference.need((valid, invalid, raw_cases, omissions) == (108, 168, 2, 17), "complete generation census")
    for row in index["files"]:
        data = generated[row["path"]]
        reference.need(len(data) == row["bytes"] and hashlib.sha256(data).hexdigest() == row["sha256"],
                       "generated bytes match published independent snapshot: " + row["path"])
    # The output is a corpus artifact, never an application checkout. Remove it on failure.
    args.output.mkdir()
    completed = False
    try:
        for name, raw in generated.items():
            (args.output / name).write_bytes(raw)
        (args.output / "index.json").write_bytes(args.index.read_bytes())
        command = [sys.executable, str(ROOT / "scripts/detached_artifact_ingestion_reference.py"),
                   "--index", str(args.output / "index.json"), "--index-sha256", args.index_sha256,
                   "--family-roster", str(roster), "--arrival-reference",
                   str(ROOT / "scripts/detached_artifact_digest_reference.py")]
        subprocess.run(command, check=True, timeout=60)
        completed = True
    finally:
        if not completed:
            shutil.rmtree(args.output)
    print(json.dumps({"state": "ingestion-regenerated-and-independently-verified",
        "generated_cases": valid + invalid + raw_cases, "valid": valid, "invalid": invalid,
        "raw": raw_cases, "omissions": omissions, "preserved_recovery_files": 8,
        "index_sha256": args.index_sha256, "SDK_execution": "not_claimed"}, sort_keys=True))


if __name__ == "__main__":
    main()
