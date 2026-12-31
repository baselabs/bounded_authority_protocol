"""Independent canonical encoding of the host projection fixture vocabulary."""
from datetime import datetime
from hashlib import sha256
import base64
import json
import re

GROUPS = ("path", "relationships", "attributes", "arguments", "derived")
CIPHERTEXT_DOMAIN = b"BAP-HOST-PROJECTION\0CIPHERTEXT\0"
INVALID = {"verdict": "invalid"}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def canonical(value):
    # The corpus uses ASCII member names and whole-valued numbers, where
    # Python's compact JSON encoding over this typed representation agrees with JCS.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def ciphertext_digest(data, limit=1_073_741_824):
    if not 0 < len(data) <= limit:
        raise ValueError("ciphertext size")
    raw = sha256(CIPHERTEXT_DOMAIN + data).digest()
    if raw == bytes(32):
        raise ValueError("zero digest")
    return b64(raw)


def typed(value):
    if value is None:
        return ["null"]
    if type(value) is float:
        return ["float", int(value) if value.is_integer() else value]
    if type(value) in (bool, int, str):
        return [{bool: "boolean", int: "integer", str: "string"}[type(value)], value]
    if isinstance(value, list):
        return ["array", list(map(typed, value))]
    return ["object", {key: typed(child) for key, child in value.items()}]


def schema_valid(descriptor):
    if isinstance(descriptor, str):
        return descriptor in ("boolean", "integer", "float", "string", "decimal", "ciphertext_digest")
    if not isinstance(descriptor, dict) or len(descriptor) != 1:
        return False
    (key, arg), = descriptor.items()
    if key == "timestamp":
        return type(arg) is int and 0 <= arg <= 6
    if key == "enum":
        return type(arg) is list and bool(arg) and all(type(x) is str and x for x in arg) and len(set(arg)) == len(arg)
    if key == "array":
        return schema_valid(arg)
    return key == "object" and isinstance(arg, dict) and all(
        name and type(field) is dict and set(field) == {"optional", "type"}
        and type(field["optional"]) is bool and schema_valid(field["type"])
        for name, field in arg.items()
    )


def project_value(descriptor, value):
    if isinstance(descriptor, dict):
        (kind, arg), = descriptor.items()
        if kind == "object" and type(value) is dict and value.keys() <= arg.keys():
            return {
                name: None if field["optional"] and value.get(name) is None
                else project_value(field["type"], value.get(name))
                for name, field in arg.items()
            }
        if kind == "array" and type(value) is list:
            return [project_value(arg, item) for item in value]
        if kind == "enum" and value in arg:
            return value
        if kind == "timestamp" and isinstance(value, str):
            fraction = "" if arg == 0 else rf"\.[0-9]{{{arg}}}"
            if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}" + fraction + "Z", value):
                if int(value[:4]) == 0:
                    # The normalized proleptic year 0000 shares leap-year status with year 2000.
                    datetime.fromisoformat("2000" + value[4:])
                else:
                    datetime.fromisoformat(value)
                return value
    elif descriptor == "decimal" and type(value) is str:
        if value != "-0" and re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?", value):
            return value
    elif descriptor == "ciphertext_digest" and type(value) is str:
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
            decoded = base64.urlsafe_b64decode(value + "=")
            if decoded != bytes(32) and b64(decoded) == value:
                return value
    elif descriptor in {"boolean": (bool,), "integer": (int,), "float": (float,), "string": (str,)}:
        if type(value) in {"boolean": (bool,), "integer": (int,), "float": (float,), "string": (str,)}[descriptor]:
            return value
    raise ValueError("projection type")


def execute(row):
    try:
        if row["surface"] == "ciphertext":
            return {"verdict": "valid", "digest": ciphertext_digest(bytes.fromhex(row["hex"]), row["limit"])}
        d = row["declaration"]
        if set(d) != {"resource_type", "action", "version", "members"}:
            return INVALID
        resource, action, version = d["resource_type"], d["action"], d["version"]
        if not all(re.fullmatch(r"[a-z][a-z0-9_-]*", value) for value in (resource, action)) or not version:
            return INVALID
        members = d["members"]
        if set(members) != {"environment", *GROUPS} or members["environment"] != {"optional": False, "type": "string"}:
            return INVALID
        if any(members[g]["optional"] or list(members[g]["type"]) != ["object"] for g in GROUPS):
            return INVALID
        root = {"object": members}
        if not schema_valid(root):
            return INVALID
        value = project_value(root, row["members"])
        if not value["environment"]:
            return INVALID
        projected = dict(value, resource_type=resource, action=action, version=version)
        operation = resource + "." + action
        projection = typed(projected)
        request = canonical([operation, projection])
        return {
            "verdict": "valid", "bytes": b64(canonical(projection)),
            "request_digests": {str(major): b64(sha256(f"BAP{major}-REQUEST\0".encode() + request).digest())
                                for major in (1, 2, 3)},
        }
    except (ValueError, TypeError, KeyError):
        return INVALID
