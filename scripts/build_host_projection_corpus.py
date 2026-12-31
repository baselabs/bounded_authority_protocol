#!/usr/bin/env python3
"""Build exact host-projection vectors using the independent reference."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from host_projection_reference import b64, canonical, ciphertext_digest, execute

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "priv/conformance/application-profiles/host-projection"
SOURCES = ("scripts/build_host_projection_corpus.py", "scripts/host_projection_reference.py")


def field(kind, optional=False):
    return {"optional": optional, "type": kind}


def object_type(**fields):
    return field({"object": fields})


def cases():
    declaration = dict(
        resource_type="records", action="update", version="2026-12-14",
        members=dict(
            environment=field("string"),
            path=object_type(record_id=field("string")),
            relationships=object_type(group_id=field("string"), parent_id=field("string")),
            attributes=object_type(
                amount=field("decimal"), effective_at=field({"timestamp": 3}),
                status=field({"enum": ["pending", "confirmed"]}), payload=field("ciphertext_digest"),
                description=field("string", optional=True),
            ),
            arguments=object_type(
                count=field("integer"), approved=field("boolean"),
                tags=field({"array": "string"}), weight=field("float"),
            ),
            derived=object_type(policy_binding=field("string")),
        ),
    )
    ciphertext = b"opaque.ciphertext\x00exact"
    members = dict(
        environment="live",
        path={"record_id": "rec-1"}, relationships={"group_id": "g-1", "parent_id": "p-1"},
        attributes=dict(amount="-23.04", effective_at="2028-02-29T13:24:25.012Z",
                        status="pending", payload=ciphertext_digest(ciphertext)),
        arguments=dict(count=3, approved=True, tags=["one", "two"], weight=3.0),
        derived=dict(policy_binding="derived-binding-value"),
    )
    yield dict(id="base", surface="project", declaration=declaration, members=members)
    for label, trail, value in [
        ("different-path", ("path", "record_id"), "rec-2"),
        ("different-group", ("relationships", "group_id"), "g-2"),
        ("different-parent", ("relationships", "parent_id"), "p-2"),
        ("different-environment", ("environment",), "test"),
        ("empty-environment", ("environment",), ""),
        ("explicit-null", ("attributes", "description"), None),
        ("empty-string", ("attributes", "description"), ""),
        ("different-derived", ("derived", "policy_binding"), "another-binding"),
        ("decimal-leading-zero", ("attributes", "amount"), "023.04"),
        ("decimal-trailing-zero", ("attributes", "amount"), "23.040"),
        ("decimal-negative-zero", ("attributes", "amount"), "-0"),
        ("decimal-number", ("attributes", "amount"), 23),
        ("timestamp-offset", ("attributes", "effective_at"), "2028-02-29T13:24:25.012+00:00"),
        ("timestamp-precision", ("attributes", "effective_at"), "2028-02-29T13:24:25.01Z"),
        ("timestamp-invalid-day", ("attributes", "effective_at"), "2027-02-29T13:24:25.012Z"),
        ("enum-unknown", ("attributes", "status"), "Pending"),
        ("digest-padded", ("attributes", "payload"), ciphertext_digest(ciphertext) + "="),
        ("digest-zero", ("attributes", "payload"), b64(bytes(32))),
        ("extra-attribute", ("attributes", "unknown"), 3),
        ("null-required", ("relationships", "parent_id"), None),
        ("wrong-type", ("arguments", "count"), 3.0),
    ]:
        inputs = deepcopy(members)
        parent = inputs
        for key in trail[:-1]:
            parent = parent[key]
        parent[trail[-1]] = value
        yield dict(id=label, surface="project", declaration=declaration, members=inputs)
    yield dict(id="different-version", surface="project",
               declaration={**declaration, "version": "2026-12-15"}, members=members)
    extra = deepcopy(declaration)
    extra["members"]["relationships"]["type"]["object"]["model"] = field("unrecognized")
    yield dict(id="unknown-declaration-type", surface="project", declaration=extra, members=members)
    for label, value, limit in [
        ("ciphertext-exact", ciphertext, len(ciphertext)),
        ("ciphertext-different-by-one-byte", ciphertext + b"!", len(ciphertext) + 1),
        ("ciphertext-too-long", ciphertext, len(ciphertext) - 1),
        ("ciphertext-empty", b"", 64),
    ]:
        yield dict(id=label, surface="ciphertext", hex=value.hex(), limit=limit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = [{**row, "expected": execute(row)} for row in cases()]
    data = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    counts = {result: sum(row["expected"]["verdict"] == result for row in rows) for result in ("valid", "invalid")}
    index = canonical({
        "format": "bap-host-projection/1", "case_count": len(rows), "counts": counts,
        "files": [{"path": "cases.json", "sha256": sha256(data).hexdigest(), "bytes": len(data)}],
        "sources": {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES},
    }) + b"\n"
    if args.check:
        assert data == (OUT / "cases.json").read_bytes()
        assert index == (OUT / "index.json").read_bytes()
    else:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "cases.json").write_bytes(data)
        (OUT / "index.json").write_bytes(index)
    print(f"{len(rows)} host-projection cases")


if __name__ == "__main__":
    main()
