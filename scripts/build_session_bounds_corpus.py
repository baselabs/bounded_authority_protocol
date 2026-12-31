#!/usr/bin/env python3
"""Independent session-bounds corpus construction with real ephemeral signing.

The oracle derives its grammar and bytes from the specification. It imports no
protocol implementation. Private signing keys remain in the generating process.
"""
from __future__ import annotations

import base64
import collections
import copy
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "priv/conformance/attestation-profiles/session-bounds"
DOMAIN = b"BAP-SESSION-BOUNDS\x00BOUNDS\x00"
OPERATION = "ba.acp.session.create"
STATEMENT_TYP = "ba+session-bounds"
ACK_TYP = "ba+enforcement-acknowledgment"
INVOCATION = "123e4567-e89b-42d3-a456-426614174000"
MAGNITUDE = 9007199254740991
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
MAXIMA = {"array_items": 256, "string_bytes": 8192, "key_bytes": 128, "object_members": 64,
          "depth": 32, "total_nodes": 4096, "jcs_bytes": 65536, "json_bytes": 65536,
          "path_segments": 32, "uri_bytes": 8192, "identifier_bytes": 512, "nonce_bytes": 512,
          "compact_bytes": 65536, "encoded_segment_bytes": 32768, "decoded_segment_bytes": 24576,
          "anchor_bytes": 8192, "kid_bytes": 128, "integer_magnitude": MAGNITUDE,
          "clock_skew": 60, "proof_max_age": 300}


def require(value):
    if not value:
        raise ValueError("invalid")


def canonical(value):
    if value is None or isinstance(value, (bool, int, str)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    if isinstance(value, list):
        return b"[" + b",".join(canonical(v) for v in value) + b"]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return b"{" + b",".join(canonical(k) + b":" + canonical(value[k]) for k in keys) + b"}"
    raise ValueError("invalid")


def typed(value):
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["boolean", value]
    if isinstance(value, int):
        return ["integer", value]
    if isinstance(value, str):
        return ["string", value]
    if isinstance(value, list):
        return ["array", [typed(v) for v in value]]
    if isinstance(value, dict):
        return ["object", {k: typed(v) for k, v in value.items()}]
    raise ValueError("invalid")


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def un64(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]+", value))
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    require(b64(raw) == value)
    return raw


def digest(value):
    raw = un64(value)
    require(len(raw) == 32 and raw != bytes(32))
    return raw


def bounds(overrides=None):
    b = MAXIMA.copy()
    require(overrides is None or type(overrides) is dict)
    for key, value in ({} if overrides is None else overrides).items():
        require(key in b and type(value) is int and 0 < value <= b[key])
        b[key] = value
    return b


def string(value, limit, nonempty=True):
    require(isinstance(value, str))
    raw = value.encode("utf-8")
    require((not nonempty or len(raw) > 0) and len(raw) <= limit)
    return value


def opaque(value, b):
    string(value, b["identifier_bytes"])
    require(all(ord(c) >= 32 and not 127 <= ord(c) <= 159 for c in value))
    return value


def identifier(value, b):
    string(value, b["identifier_bytes"])
    if ":" in value:
        require(re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", value))
        require(re.fullmatch(r"(?:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+", value))
        urlsplit(value)
    return value


def kid(value, b):
    string(value, b["kid_bytes"])
    require(re.fullmatch(r"[A-Za-z0-9._~-]+", value))
    return value


def integer(value, b):
    require(type(value) is int and abs(value) <= b["integer_magnitude"])
    return value


def closed(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys))


def tree(value, b, depth=0, nodes=None):
    nodes = [0] if nodes is None else nodes
    nodes[0] += 1
    require(depth <= b["depth"] and nodes[0] <= b["total_nodes"])
    if isinstance(value, dict):
        require(depth < b["depth"] and len(value) <= b["object_members"])
        for key, child in value.items():
            string(key, b["key_bytes"], False)
            tree(child, b, depth + 1, nodes)
    elif isinstance(value, list):
        require(depth < b["depth"] and len(value) <= b["array_items"])
        for child in value:
            tree(child, b, depth + 1, nodes)
    elif isinstance(value, str):
        string(value, b["string_bytes"], False)
    elif type(value) is int:
        integer(value, b)
    else:
        require(value is None or isinstance(value, bool))


def canonical_bounded(value, b):
    tree(value, b)
    raw = canonical(value)
    require(len(raw) <= b["jcs_bytes"] and len(raw) <= b["json_bytes"])
    return raw


def path(value, b):
    string(value, b["string_bytes"])
    require(value.startswith("/") and "\\" not in value)
    require(all(ord(c) >= 32 and ord(c) != 127 for c in value))
    parts = [] if value == "/" else value[1:].split("/")
    require(len(parts) <= b["path_segments"] and all(p not in ("", ".", "..") for p in parts))
    return value


def endpoint(value, b):
    string(value, b["uri_bytes"])
    require(value.isascii() and value.startswith("https://"))
    require(all(32 < ord(c) < 127 for c in value) and not any(c in value for c in "?#\\*"))
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.netloc and parsed.path.startswith("/") and "@" not in parsed.netloc)
    authority = parsed.netloc
    if authority.startswith("["):
        at = authority.find("]")
        require(at > 1)
        host = authority[1:at]
        require("%" not in host and not host.lower().startswith("v") and host == host.lower())
        ipaddress.IPv6Address(host)
        tail = authority[at + 1:]
        require(not tail or tail.startswith(":"))
        port = tail[1:] if tail else None
    else:
        require(authority.count(":") <= 1)
        host, separator, port_text = authority.partition(":")
        require(host and host == host.lower())
        require(re.fullmatch(r"(?:[a-z0-9._~!$&'()+,;=-]|%[0-9a-f]{2})+", host))
        if re.fullmatch(r"[0-9.]+", host):
            require(str(ipaddress.IPv4Address(host)) == host)
        port = port_text if separator else None
    if port is not None:
        require(port.isdigit() and str(int(port)) == port and 0 < int(port) <= 65535 and int(port) != 443)
    raw_path = parsed.path
    require(all(part not in (".", "..") for part in raw_path.split("/")))
    at = 0
    unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    path_chars = unreserved + "!$&'()*+,;=:@/"
    while at < len(raw_path):
        if raw_path[at] == "%":
            encoded = raw_path[at + 1:at + 3]
            require(len(encoded) == 2 and re.fullmatch(r"[0-9A-F]{2}", encoded))
            require(chr(int(encoded, 16)) not in unreserved)
            at += 3
        else:
            require(raw_path[at] in path_chars)
            at += 1
    return value


def roots(values, b, cap=None):
    require(isinstance(values, list) and len(values) <= (min(64, b["array_items"]) if cap else b["array_items"]))
    seen = set()
    for root in values:
        closed(root, ("path", "mode"))
        name = path(root["path"], b)
        require(name not in seen and root["mode"] in ("read", "write"))
        seen.add(name)
    return sorted(copy.deepcopy(values), key=lambda row: row["path"].encode())


def argv(values, b, pattern=False):
    require(isinstance(values, list) and len(values) <= b["array_items"])
    for i, value in enumerate(values):
        if pattern and isinstance(value, dict):
            require(value == {"rest": True} and i == len(values) - 1)
        else:
            string(value, b["string_bytes"], False)
            require("\x00" not in value)
    return values


def canonical_policy(value, b):
    require(isinstance(value, dict) and set(value) in (
        {"file_system_roots", "command_patterns", "network_destinations"},
        {"file_system_roots", "command_patterns", "network_destinations", "publication"}))
    normalized = {"file_system_roots": roots(value["file_system_roots"], b, True)}
    commands = value["command_patterns"]
    require(isinstance(commands, list) and len(commands) <= min(64, b["array_items"]))
    for command in commands:
        closed(command, ("executable", "arguments"))
        path(command["executable"], b)
        argv(command["arguments"], b, True)
    command_bytes = [canonical(command) for command in commands]
    require(len(set(command_bytes)) == len(commands))
    normalized["command_patterns"] = sorted(copy.deepcopy(commands), key=canonical)
    destinations = value["network_destinations"]
    require(isinstance(destinations, list) and len(destinations) <= min(64, b["array_items"]))
    for destination in destinations:
        endpoint(destination, b)
    require(len(set(destinations)) == len(destinations))
    normalized["network_destinations"] = sorted(destinations, key=lambda d: d.encode())
    if "publication" in value:
        closed(value["publication"], ("broker",))
        endpoint(value["publication"]["broker"], b)
        normalized["publication"] = copy.deepcopy(value["publication"])
    require(len(coverage(normalized)) <= b["array_items"])
    canonical_bounded(normalized, b)
    return normalized


def bounds_digest(policy, b):
    raw = canonical_bounded(canonical_policy(policy, b), b)
    return hashlib.sha256(DOMAIN + len(raw).to_bytes(8, "big") + raw).digest()


def coverage(policy):
    result = {}
    for name, mechanism in (("file_system_roots", "filesystem-mediation"), ("command_patterns", "process-mediation"), ("network_destinations", "network-mediation")):
        values = policy[name]
        result["/" + name] = {mechanism} if values else {mechanism, "deny-all"}
        for i in range(len(values)):
            result[f"/{name}/{i}"] = {mechanism}
    result["/publication"] = {"publication-broker"} if "publication" in policy else {"deny-all"}
    if "publication" in policy:
        result["/publication/broker"] = {"publication-broker"}
    return result


def mechanisms(policy):
    return [{"member": member, "mechanism": "deny-all" if "deny-all" in allowed else next(iter(allowed))}
            for member, allowed in sorted(coverage(policy).items())]


def canonical_session(context, b):
    closed(context, ("working_directory", "roots", "tool_servers"))
    directory = path(context["working_directory"], b)
    requested = roots(context["roots"], b)
    require(any(contains(root["path"], directory) for root in requested))
    servers = context["tool_servers"]
    require(isinstance(servers, list) and len(servers) <= b["array_items"])
    names = set()
    for server in servers:
        require(isinstance(server, dict))
        if "type" in server:
            closed(server, ("type", "name", "url", "headers"))
            require(server["type"] in ("http", "sse") and server["headers"] == [])
            endpoint(server["url"], b)
        else:
            closed(server, ("name", "command", "args", "env"))
            path(server["command"], b)
            argv(server["args"], b)
            require(server["env"] == [])
        name = opaque(server["name"], b)
        require(name not in names)
        names.add(name)
    result = {"working_directory": directory, "roots": requested,
              "tool_servers": sorted(copy.deepcopy(servers), key=lambda row: row["name"].encode())}
    canonical_bounded(result, b)
    return result


def contains(ancestor, child):
    return ancestor == "/" or ancestor == child or child.startswith(ancestor + "/")


def command_matches(pattern, server):
    if pattern["executable"] != server["command"]:
        return False
    tokens, actual = pattern["arguments"], server["args"]
    rest = bool(tokens) and tokens[-1] == {"rest": True}
    exact = tokens[:-1] if rest else tokens
    return actual[:len(exact)] == exact and (len(actual) >= len(exact) if rest else len(actual) == len(exact))


def containment(policy, context, b):
    policy = canonical_policy(policy, b)
    context = canonical_session(context, b)
    allowed = policy["file_system_roots"]
    require(any(contains(root["path"], context["working_directory"]) for root in allowed))
    for wanted in context["roots"]:
        require(any(contains(root["path"], wanted["path"]) and (root["mode"] == "write" or wanted["mode"] == "read") for root in allowed))
    for server in context["tool_servers"]:
        if "type" in server:
            require(server["url"] in policy["network_destinations"])
        else:
            require(any(command_matches(pattern, server) for pattern in policy["command_patterns"]))
            require(any(contains(root["path"], server["command"]) for root in allowed))
    return True


def session_arguments(intent, b):
    closed(intent, ("working_directory", "roots", "tool_servers", "bounds_digest", "statement_digest"))
    for name in ("bounds_digest", "statement_digest"):
        digest(intent[name])
    result = canonical_session({k: intent[k] for k in ("working_directory", "roots", "tool_servers")}, b)
    result.update({k: intent[k] for k in ("bounds_digest", "statement_digest")})
    canonical_bounded([OPERATION, typed(result)], b)
    return result


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def jwk(key):
    return {"crv": "Ed25519", "kty": "OKP", "x": b64(public(key))}


def sign_raw(header, payload, key):
    message = (b64(header) + "." + b64(payload)).encode()
    return message.decode() + "." + b64(key.sign(message))


def sign(header, payload, key):
    return sign_raw(canonical(header), canonical(payload), key)


def pairs(values):
    result = {}
    for key, value in values:
        require(key not in result)
        result[key] = value
    return result


def parse(token, b, canonical_required=True):
    require(isinstance(token, str) and 0 < len(token) <= (min(b["compact_bytes"], b["anchor_bytes"]) if canonical_required else b["compact_bytes"]))
    segments = token.split(".")
    require(len(segments) == 3 and all(0 < len(s) <= b["encoded_segment_bytes"] for s in segments))
    raw = [un64(s) for s in segments]
    require(all(len(s) <= b["decoded_segment_bytes"] for s in raw) and len(raw[2]) == 64)
    header, payload = (json.loads(part, object_pairs_hook=pairs) for part in raw[:2])
    tree(header, b); tree(payload, b)
    if canonical_required:
        require(canonical(header) == raw[0] and canonical(payload) == raw[1])
    return header, payload, raw[2], ".".join(segments[:2]).encode()


def historical(key, issued_at, b):
    closed(key, ("key_id", "public_key", "valid_from", "valid_before"))
    kid(key["key_id"], b)
    raw = un64(key["public_key"])
    require(len(raw) == 32 and raw not in (bytes(32), b"\x01" + bytes(31)))
    integer(key["valid_from"], b)
    upper = key["valid_before"]
    if upper is not None:
        integer(upper, b)
        require(upper > key["valid_from"])
    require(key["valid_from"] <= issued_at and (upper is None or issued_at < upper))
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def statement_decode(token, b):
    header, p, signature, message = parse(token, b)
    closed(header, ("alg", "kid", "typ"))
    require(header["alg"] == "EdDSA" and header["typ"] == STATEMENT_TYP)
    kid(header["kid"], b)
    closed(p, ("v", "iss", "aud", "build_identity", "nonce", "iat", "nbf", "exp", "decision_id", "bounds", "bounds_digest"))
    require(type(p["v"]) is int and p["v"] == 1)
    for name in ("iss", "aud", "decision_id"):
        identifier(p[name], b)
    string(p["build_identity"], b["identifier_bytes"])
    string(p["nonce"], b["nonce_bytes"])
    for name in ("iat", "nbf", "exp"):
        integer(p[name], b)
    require(p["iat"] < p["exp"] and p["nbf"] < p["exp"])
    require(canonical_policy(p["bounds"], b) == p["bounds"])
    digest(p["bounds_digest"])
    return header, p, signature, message


def statement_check(token, expected):
    closed(expected, ("trusted_issuer", "issuer", "audience", "build_identity", "nonce", "decision_id", "evaluation_time", "clock_skew", "seen_nonces", "bounds"))
    b = bounds(expected["bounds"])
    for name in ("issuer", "audience", "decision_id"):
        identifier(expected[name], b)
    string(expected["build_identity"], b["identifier_bytes"])
    string(expected["nonce"], b["nonce_bytes"])
    now = integer(expected["evaluation_time"], b)
    skew = expected["clock_skew"]
    require(type(skew) is int and 0 <= skew <= b["clock_skew"])
    seen = expected["seen_nonces"]
    require(isinstance(seen, list) and len(seen) <= b["array_items"])
    for nonce in seen:
        string(nonce, b["nonce_bytes"])
    require(len(set(seen)) == len(seen) and expected["nonce"] not in seen)
    header, p, signature, message = statement_decode(token, b)
    for claim, context in (("iss", "issuer"), ("aud", "audience"), ("build_identity", "build_identity"), ("nonce", "nonce"), ("decision_id", "decision_id")):
        require(p[claim] == expected[context])
    require(header["kid"] == expected["trusted_issuer"]["key_id"])
    require(digest(p["bounds_digest"]) == bounds_digest(p["bounds"], b))
    require(p["iat"] <= now + skew and p["nbf"] <= now + skew and p["exp"] > now - skew)
    historical(expected["trusted_issuer"], p["iat"], b).verify(signature, message)
    return p


def acknowledgment_decode(token, b):
    header, p, signature, message = parse(token, b)
    closed(header, ("alg", "kid", "typ"))
    require(header["alg"] == "EdDSA" and header["typ"] == ACK_TYP)
    kid(header["kid"], b)
    closed(p, ("v", "bounds_digest", "statement_digest", "ba_inv", "session_id", "iat", "mechanisms"))
    require(type(p["v"]) is int and p["v"] == 1)
    digest(p["bounds_digest"]); digest(p["statement_digest"])
    require(isinstance(p["ba_inv"], str) and UUID.fullmatch(p["ba_inv"]))
    opaque(p["session_id"], b)
    integer(p["iat"], b)
    entries = p["mechanisms"]
    require(isinstance(entries, list) and len(entries) <= b["array_items"])
    names = []
    for entry in entries:
        closed(entry, ("member", "mechanism"))
        require(isinstance(entry["member"], str))
        require(re.fullmatch(r"/(?:file_system_roots|command_patterns|network_destinations)(?:/(?:0|[1-9][0-9]*))?|/publication(?:/broker)?", entry["member"]))
        require(entry["mechanism"] in ("filesystem-mediation", "process-mediation", "network-mediation", "publication-broker", "deny-all"))
        names.append(entry["member"])
    require(names == sorted(set(names), key=lambda value: value.encode()))
    return header, p, signature, message


def acknowledgment_check(token, expected):
    closed(expected, ("trusted_host", "invocation_id", "session_id", "bounds_statement", "statement_context", "session_context"))
    p = statement_check(expected["bounds_statement"], expected["statement_context"])
    b = bounds(expected["statement_context"]["bounds"])
    containment(p["bounds"], expected["session_context"], b)
    require(UUID.fullmatch(expected["invocation_id"]))
    opaque(expected["session_id"], b)
    header, ack, signature, message = acknowledgment_decode(token, b)
    require(header["kid"] == expected["trusted_host"]["key_id"])
    require(ack["bounds_digest"] == p["bounds_digest"])
    require(digest(ack["statement_digest"]) == hashlib.sha256(expected["bounds_statement"].encode()).digest())
    require(ack["ba_inv"] == expected["invocation_id"] and ack["session_id"] == expected["session_id"])
    required = coverage(p["bounds"])
    require({entry["member"] for entry in ack["mechanisms"]} == set(required))
    require(all(entry["mechanism"] in required[entry["member"]] for entry in ack["mechanisms"]))
    historical(expected["trusted_host"], ack["iat"], b).verify(signature, message)
    return ack


def session_check(grant, proof, expected):
    closed(expected, ("trusted_issuer", "issuer", "audience", "target_uri", "invocation_id", "proof_max_age", "intent", "bounds_statement", "statement_context"))
    statement = statement_check(expected["bounds_statement"], expected["statement_context"])
    b = bounds(expected["statement_context"]["bounds"])
    args = session_arguments(expected["intent"], b)
    require(args["bounds_digest"] == statement["bounds_digest"])
    require(digest(args["statement_digest"]) == hashlib.sha256(expected["bounds_statement"].encode()).digest())
    containment(statement["bounds"], {k: args[k] for k in ("working_directory", "roots", "tool_servers")}, b)
    gh, gp, gs, gm = parse(grant, b, False)
    closed(gh, ("alg", "kid", "typ"))
    require(gh == {"alg": "EdDSA", "typ": "ba+cap", "kid": expected["trusted_issuer"]["key_id"]})
    closed(gp, ("v", "iss", "aud", "jti", "iat", "nbf", "exp", "cnf", "operations"))
    require(type(gp["v"]) is int and gp["v"] == 2)
    require(gp["iss"] == expected["issuer"] and expected["audience"] in gp["aud"])
    now, skew = expected["statement_context"]["evaluation_time"], expected["statement_context"]["clock_skew"]
    age = expected["proof_max_age"]
    require(type(age) is int and 0 < age <= b["proof_max_age"])
    for field in ("iat", "nbf", "exp"):
        integer(gp[field], b)
    require(gp["iat"] < gp["exp"] and gp["nbf"] < gp["exp"] and gp["iat"] <= now + skew and gp["nbf"] <= now + skew and gp["exp"] > now - skew)
    ed25519.Ed25519PublicKey.from_public_bytes(un64(expected["trusted_issuer"]["public_key"])).verify(gs, gm)
    h, p, signature, message = parse(proof, b, False)
    closed(h, ("alg", "jwk", "typ"))
    require(h["alg"] == "EdDSA" and h["typ"] == "dpop+jwt")
    closed(h["jwk"], ("crv", "kty", "x"))
    require(h["jwk"]["crv"] == "Ed25519" and h["jwk"]["kty"] == "OKP")
    closed(p, ("v", "jti", "iat", "htm", "htu", "ath", "ba_inv", "ba_op", "ba_req", "nonce"))
    require(type(p["v"]) is int and p["v"] == 2)
    require(p["htm"] == "POST" and p["htu"] == expected["target_uri"] and p["ba_op"] == OPERATION)
    require(p["ba_inv"] == expected["invocation_id"] and p["nonce"] == statement["nonce"])
    require(now - age - skew <= integer(p["iat"], b) <= now + skew)
    identifier(p["jti"], b)
    require(gp["cnf"] == {"jkt": b64(hashlib.sha256(canonical(h["jwk"])).digest())})
    require(digest(p["ath"]) == hashlib.sha256(grant.encode()).digest())
    require(digest(p["ba_req"]) == hashlib.sha256(b"BAP2-REQUEST\x00" + canonical([OPERATION, typed(args)])).digest())
    operations = [op for op in gp["operations"] if op["name"] == OPERATION]
    require(len(operations) == 1 and operations[0]["selectors"])
    for selector in operations[0]["selectors"]:
        if selector == {"kind": "all"}:
            continue
        closed(selector, ("kind", "path", "value"))
        actual = args
        for member in selector["path"]:
            actual = actual[member]
        require(selector["kind"] == "equals" and type(actual) is type(selector["value"]) and actual == selector["value"])
    ed25519.Ed25519PublicKey.from_public_bytes(un64(h["jwk"]["x"])).verify(signature, message)
    return p


def verdict(function):
    try:
        function()
        return "valid"
    except (ValueError, TypeError, KeyError, UnicodeError, IndexError, OverflowError):
        return "invalid"
    except Exception as error:
        # Cryptography's real signature failure is an expected refusal. Other
        # exceptions are construction bugs, not negative-case evidence.
        from cryptography.exceptions import InvalidSignature
        if isinstance(error, InvalidSignature):
            return "invalid"
        raise


def main():
    issuer, holder, host, other = [ed25519.Ed25519PrivateKey.generate() for _ in range(4)]
    p256 = ec.generate_private_key(ec.SECP256R1())
    policy = {"file_system_roots": [{"path": "/tools", "mode": "read"}, {"path": "/work", "mode": "write"}],
              "command_patterns": [{"executable": "/tools/server", "arguments": ["serve", {"rest": True}]}],
              "network_destinations": ["https://api.example.test/mcp"],
              "publication": {"broker": "https://broker.example.test/publish"}}
    context = {"working_directory": "/work/project", "roots": [{"path": "/work", "mode": "read"}],
               "tool_servers": [{"name": "local", "command": "/tools/server", "args": ["serve", "--quiet"], "env": []},
                                {"type": "http", "name": "remote", "url": "https://api.example.test/mcp", "headers": []}]}
    sh = {"typ": STATEMENT_TYP, "alg": "EdDSA", "kid": "session-issuer"}
    sp = {"v": 1, "iss": "urn:example:issuer", "aud": "urn:example:audience", "build_identity": "sha256:opaque-build",
          "nonce": "session-challenge", "iat": 900, "nbf": 900, "exp": 1100, "decision_id": "urn:example:decision",
          "bounds": canonical_policy(policy, bounds()), "bounds_digest": b64(bounds_digest(policy, bounds()))}
    statement = sign(sh, sp, issuer)
    se = {"trusted_issuer": {"key_id": sh["kid"], "public_key": b64(public(issuer)), "valid_from": 0, "valid_before": None},
          "issuer": sp["iss"], "audience": sp["aud"], "build_identity": sp["build_identity"], "nonce": sp["nonce"],
          "decision_id": sp["decision_id"], "evaluation_time": 1000, "clock_skew": 0, "seen_nonces": [], "bounds": {}}
    ah = {"typ": ACK_TYP, "alg": "EdDSA", "kid": "session-host"}
    ap = {"v": 1, "bounds_digest": sp["bounds_digest"], "statement_digest": b64(hashlib.sha256(statement.encode()).digest()),
          "ba_inv": INVOCATION, "session_id": "session:one", "iat": 1000, "mechanisms": mechanisms(sp["bounds"])}
    acknowledgment = sign(ah, ap, host)
    ae = {"trusted_host": {"key_id": ah["kid"], "public_key": b64(public(host)), "valid_from": 0, "valid_before": None},
          "invocation_id": INVOCATION, "session_id": ap["session_id"], "bounds_statement": statement,
          "statement_context": se, "session_context": context}
    intent = {**context, "bounds_digest": sp["bounds_digest"], "statement_digest": ap["statement_digest"]}
    gh = {"typ": "ba+cap", "alg": "EdDSA", "kid": "grant-issuer"}
    gp = {"v": 2, "iss": sp["iss"], "aud": [sp["aud"]], "jti": "urn:example:grant", "iat": 0, "nbf": 0, "exp": 2000,
          "cnf": {"jkt": b64(hashlib.sha256(canonical(jwk(holder))).digest())}, "operations": [{"name": OPERATION, "selectors": [{"kind": "all"}]}]}
    grant = sign(gh, gp, issuer)
    ph = {"typ": "dpop+jwt", "alg": "EdDSA", "jwk": jwk(holder)}
    pp = {"v": 2, "jti": "urn:example:session-proof", "iat": 1000, "htm": "POST", "htu": "https://agent.example.test/acp",
          "ath": b64(hashlib.sha256(grant.encode()).digest()), "ba_inv": INVOCATION, "ba_op": OPERATION,
          "ba_req": b64(hashlib.sha256(b"BAP2-REQUEST\x00" + canonical([OPERATION, typed(session_arguments(intent, bounds()))])).digest()),
          "nonce": sp["nonce"]}
    proof = sign(ph, pp, holder)
    pe = {"trusted_issuer": {"key_id": gh["kid"], "public_key": b64(public(issuer))}, "issuer": sp["iss"], "audience": sp["aud"],
          "target_uri": pp["htu"], "invocation_id": INVOCATION, "proof_max_age": 300, "intent": intent,
          "bounds_statement": statement, "statement_context": se}
    profile = {"profile": "bap-attestation/session-bounds", "policy": policy, "session_context": context,
               "bounds_statement": statement, "statement_expected": se, "enforcement_acknowledgment": acknowledgment,
               "acknowledgment_expected": ae, "grant_compact": grant, "proof_compact": proof, "session_expected": pe,
               "holder_public_key": b64(public(holder))}
    cases = []

    def add_policy(label, value, valid=True, limits=None, family="canonical-bounds", recipe=None):
        b = bounds(limits)
        wanted = "valid" if valid else "invalid"
        assert verdict(lambda: canonical_policy(value, b)) == wanted, label + " policy oracle"
        if not valid and recipe is None:
            # Invalid wire policies remain representable in every SDK, including
            # statically typed APIs whose native records cannot omit a member.
            add_signed(label, token=sign(sh, {**sp, "bounds": value}, issuer),
                       expected={**se, "bounds": limits or {}}, dec=False, family=family)
            return
        case = {"id": label, "family": family, "kind": "canonical", "bounds": limits or {}, "expected": wanted}
        if recipe:
            case["recipe"] = recipe
        else:
            case["policy"] = value
        if valid:
            raw = canonical_bounded(canonical_policy(value, b), b)
            case.update(canonical=b64(raw), digest=b64(bounds_digest(value, b)))
        cases.append(case)

    def add_containment(label, value=policy, actual=context, valid=True):
        wanted = "valid" if valid else "invalid"
        assert verdict(lambda: containment(value, actual, bounds())) == wanted, label + " containment oracle"
        cases.append({"id": label, "family": "containment", "kind": "containment", "policy": value,
                      "context": actual, "bounds": {}, "expected": wanted})

    def add_signed(label, kind="statement", token=None, expected=None, valid=False, dec=True, family=None, producer=False, grant_token=grant):
        defaults = {"statement": (statement, se, statement_decode, statement_check), "acknowledgment": (acknowledgment, ae, acknowledgment_decode, acknowledgment_check)}
        if kind == "session":
            token, expected = token or proof, expected or pe
            check = lambda: session_check(grant_token, token, expected)
            decode_result = None
        else:
            base_token, base_expected, decode, check_fn = defaults[kind]
            token, expected = token or base_token, expected or base_expected
            limits = bounds(expected["bounds"] if kind == "statement" else expected["statement_context"]["bounds"])
            check = lambda: check_fn(token, expected)
            decode_result = "valid" if dec else "invalid"
            assert verdict(lambda: decode(token, limits)) == decode_result, label + " decode oracle"
        wanted = "valid" if valid else "invalid"
        assert verdict(check) == wanted, label + " verify oracle"
        if family is None:
            family = "session-proof" if kind == "session" else kind + ("-valid" if valid else "-refused")
        case = {"id": label, "family": family, "kind": kind, "compact": token, "context": expected,
                "expected": {"verify": wanted}, "producer": producer}
        if decode_result:
            case["expected"]["decode"] = decode_result
        if kind == "session":
            case["grant_compact"] = grant_token
        cases.append(case)

    empty = {"file_system_roots": [], "command_patterns": [], "network_destinations": []}
    add_policy("policy-base", policy)
    add_policy("policy-empty", empty)
    add_policy("policy-reversed", {**policy, "file_system_roots": list(reversed(policy["file_system_roots"]))})
    for n, path_value in enumerate(("/", "/é", "/work/%2e", "/work/A", "/work/a")):
        add_policy(f"path-valid-{n}", {**empty, "file_system_roots": [{"path": path_value, "mode": "read"}]})
    for n, path_value in enumerate(("", "work", "/a/", "/a//b", "/a/./b", "/a/../b", "C:\\work", "//server/share", "/a\\b", "/a\x00b", "/a\nb", "/a\x7fb")):
        add_policy(f"path-refused-{n}", {**empty, "file_system_roots": [{"path": path_value, "mode": "read"}]}, False)
    for n, url in enumerate(("https://api.example.test/", "https://api.example.test./mcp", "https://a!b.example.test/mcp", "https://127.0.0.1/mcp", "https://[2001:db8::1]/mcp", "https://api.example.test:444/mcp", "https://api.example.test/a%2Fb")):
        add_policy(f"endpoint-valid-{n}", {**empty, "network_destinations": [url]})
    for n, url in enumerate(("http://api.example.test/mcp", "https://API.example.test/mcp", "https://api.example.test", "https://api.example.test:443/mcp", "https://api.example.test:0444/mcp", "https://api.example.test/mcp?q=1", "https://api.example.test/mcp#x", "https://user@api.example.test/mcp", "https://*.example.test/mcp", "https://[v1.ab]/mcp", "https://[fe80::1%25eth0]/mcp", "https://api.example.test/%2E/a", "https://api.example.test/a/../b")):
        add_policy(f"endpoint-refused-{n}", {**empty, "network_destinations": [url]}, False)
    for field in empty:
        add_policy("policy-missing-" + field, {k: v for k, v in policy.items() if k != field}, False)
    add_policy("policy-extra", {**policy, "unknown": False}, False)
    for n, publication in enumerate((None, {}, {"broker": policy["publication"]["broker"], "direct": True})):
        add_policy(f"publication-refused-{n}", {**policy, "publication": publication}, False)
    for field in ("file_system_roots", "command_patterns", "network_destinations"):
        add_policy("duplicate-" + field, {**policy, field: policy[field] + policy[field]}, False)
    add_policy("root-mode-refused", {**empty, "file_system_roots": [{"path": "/work", "mode": "execute"}]}, False)
    for n, tokens in enumerate(([{"rest": False}], [{"rest": True}, "after"], ["a\x00b"], [{"rest": True, "extra": True}])):
        add_policy(f"command-refused-{n}", {**empty, "command_patterns": [{"executable": "/tool", "arguments": tokens}]}, False)
    for n, tokens in enumerate(([], [""], ["$HOME", "*"], [{"rest": True}])):
        add_policy(f"command-valid-{n}", {**empty, "command_patterns": [{"executable": "/tool", "arguments": tokens}]})
    for count, maximum, valid in ((64, 68, True), (64, 67, False), (65, 256, False)):
        value = {**empty, "file_system_roots": [{"path": f"/root/{i}", "mode": "read"} for i in range(count)]}
        add_policy(f"aggregate-{count}-{maximum}", value, valid, {"array_items": maximum}, "bounds-controls",
                   {"name": "roots-count", "count": count})
    for name, maximum in (("path_segments", 1), ("string_bytes", 3), ("object_members", 2), ("depth", 2), ("total_nodes", 3), ("jcs_bytes", 10)):
        add_policy("limit-" + name, policy, False, {name: maximum}, "bounds-controls")

    add_containment("containment-base")
    add_containment("containment-reversed", {**policy, "file_system_roots": list(reversed(policy["file_system_roots"]))}, {**context, "tool_servers": list(reversed(context["tool_servers"]))})
    add_containment("containment-empty", empty, context, False)
    add_containment("containment-empty-roots", actual={**context, "roots": []}, valid=False)
    add_containment("containment-prefix-collision", actual={**context, "working_directory": "/workspace", "roots": [{"path": "/workspace", "mode": "read"}]}, valid=False)
    for mode, valid in (("read", True), ("write", False)):
        add_containment("containment-read-" + mode, {**policy, "file_system_roots": [{"path": "/tools", "mode": "read"}, {"path": "/work", "mode": "read"}]}, {**context, "roots": [{"path": "/work", "mode": mode}]}, valid)
    for suffix, server, valid in (("rest-zero", {**context["tool_servers"][0], "args": ["serve"]}, True),
                                  ("rest-extra", {**context["tool_servers"][0], "args": ["serve", "a", "b"]}, True),
                                  ("wrong-argv", {**context["tool_servers"][0], "args": ["other"]}, False),
                                  ("env", {**context["tool_servers"][0], "env": [{"name": "A", "value": "B"}]}, False),
                                  ("headers", {**context["tool_servers"][1], "headers": [{"name": "A", "value": "B"}]}, False),
                                  ("endpoint", {**context["tool_servers"][1], "url": "https://api.example.test/other"}, False),
                                  ("sse", {**context["tool_servers"][1], "type": "sse"}, True)):
        add_containment("containment-" + suffix, actual={**context, "tool_servers": [server]}, valid=valid)
    add_containment("containment-local-unreadable", {**policy, "file_system_roots": [{"path": "/work", "mode": "write"}]}, context, False)
    add_containment("containment-duplicate-name", actual={**context, "tool_servers": [context["tool_servers"][0], context["tool_servers"][0]]}, valid=False)

    add_signed("statement-base", valid=True, producer=True)
    add_signed("statement-negative-time", token=sign(sh, {**sp, "iat": -10, "nbf": -20}, issuer),
               expected={**se, "trusted_issuer": {**se["trusted_issuer"], "valid_from": -30}}, valid=True, producer=True)
    for build in ("build with spaces", "é:opaque", "x" * 512):
        add_signed("statement-build-valid-" + str(len(cases)), token=sign(sh, {**sp, "build_identity": build}, issuer),
                   expected={**se, "build_identity": build}, valid=True, producer=True)
    add_signed("statement-build-over-limit", token=sign(sh, {**sp, "build_identity": "x" * 513}, issuer), dec=False)
    for claim, context_field in (("iss", "issuer"), ("aud", "audience"), ("decision_id", "decision_id")):
        for value in ("plain identifier with spaces", "éplain", "urn:example:opaque%2Fidentity"):
            add_signed("statement-identifier-valid-" + claim + "-" + str(len(cases)),
                       token=sign(sh, {**sp, claim: value}, issuer),
                       expected={**se, context_field: value}, valid=True, producer=True)
    add_signed("statement-seen-other", expected={**se, "seen_nonces": ["earlier-challenge"]}, valid=True)
    add_signed("statement-seen-replay", expected={**se, "seen_nonces": ["earlier-challenge", se["nonce"]]})
    add_signed("statement-seen-duplicate", expected={**se, "seen_nonces": ["earlier", "earlier"]})
    for field in ("issuer", "audience", "build_identity", "nonce", "decision_id"):
        add_signed("statement-context-" + field, expected={**se, field: "different"})
    for field, accepted, refused in (("iat", 1000, 1001), ("nbf", 1000, 1001), ("exp", 1001, 1000)):
        for value, valid in ((accepted, True), (refused, False)):
            add_signed(f"statement-time-{field}-{value}", token=sign(sh, {**sp, field: value}, issuer), valid=valid)
    for field, accepted, refused in (("valid_from", 900, 901), ("valid_before", 901, 900)):
        for value, valid in ((accepted, True), (refused, False)):
            add_signed(f"statement-key-{field}-{value}", expected={**se, "trusted_issuer": {**se["trusted_issuer"], field: value}}, valid=valid)
    wider = {**policy, "file_system_roots": [{"path": "/", "mode": "write"}]}
    add_signed("widened-policy-old-digest", token=sign(sh, {**sp, "bounds": canonical_policy(wider, bounds())}, issuer), family="relations")
    wider_statement = sign(sh, {**sp, "bounds": canonical_policy(wider, bounds()), "bounds_digest": b64(bounds_digest(wider, bounds()))}, issuer)
    add_signed("widened-policy-new-digest", token=wider_statement, valid=True, family="relations", producer=True)

    add_signed("acknowledgment-base", "acknowledgment", valid=True, producer=True)
    for field in ("bounds_digest", "statement_digest", "ba_inv", "session_id"):
        value = b64(hashlib.sha256(b"different").digest()) if field.endswith("digest") else (INVOCATION[:-1] + "1" if field == "ba_inv" else "session:other")
        add_signed("acknowledgment-binding-" + field, "acknowledgment", token=sign(ah, {**ap, field: value}, host))
    for field, accepted, refused in (("valid_from", 1000, 1001), ("valid_before", 1001, 1000)):
        for value, valid in ((accepted, True), (refused, False)):
            add_signed(f"host-key-{field}-{value}", "acknowledgment", expected={**ae, "trusted_host": {**ae["trusted_host"], field: value}}, valid=valid)
    for i, entry in enumerate(ap["mechanisms"]):
        changed = ap["mechanisms"][:i] + ap["mechanisms"][i+1:]
        add_signed(f"coverage-missing-{i}", "acknowledgment", token=sign(ah, {**ap, "mechanisms": changed}, host))
        for mechanism in ("deny-all", "filesystem-mediation", "process-mediation", "network-mediation", "publication-broker", "unknown"):
            if mechanism == entry["mechanism"]:
                continue
            changed = copy.deepcopy(ap["mechanisms"])
            changed[i]["mechanism"] = mechanism
            add_signed(f"coverage-wrong-{i}-{mechanism}", "acknowledgment", token=sign(ah, {**ap, "mechanisms": changed}, host), dec=mechanism != "unknown")
    for label, values in (("duplicate", [ap["mechanisms"][0]] + ap["mechanisms"]), ("reverse", list(reversed(ap["mechanisms"]))), ("extra", sorted(ap["mechanisms"] + [{"member": "/file_system_roots/99", "mechanism": "filesystem-mediation"}], key=lambda v: v["member"]))):
        add_signed("coverage-" + label, "acknowledgment", token=sign(ah, {**ap, "mechanisms": values}, host), dec=label == "extra")
    refreshed = sign(sh, {**sp, "nonce": "fresh-challenge", "build_identity": "fresh-build"}, issuer)
    add_signed("old-ack-new-statement", "acknowledgment", expected={**ae, "bounds_statement": refreshed, "statement_context": {**se, "nonce": "fresh-challenge", "build_identity": "fresh-build"}}, family="relations")
    for label, variant in (("empty-categories", {**empty, "file_system_roots": [{"path": "/work", "mode": "read"}]}),
                           ("lexical-index-order", {**empty, "file_system_roots": [{"path": "/work" + (f"/{i}" if i else ""), "mode": "read"} for i in range(12)]})):
        normalized = canonical_policy(variant, bounds())
        st = sign(sh, {**sp, "bounds": normalized, "bounds_digest": b64(bounds_digest(variant, bounds()))}, issuer)
        entries = mechanisms(normalized)
        ak = {**ap, "bounds_digest": b64(bounds_digest(variant, bounds())), "statement_digest": b64(hashlib.sha256(st.encode()).digest()), "mechanisms": entries}
        ex = {**ae, "bounds_statement": st, "session_context": {**context, "tool_servers": []}}
        add_signed(label, "acknowledgment", token=sign(ah, ak, host), expected=ex, valid=True, producer=True)
        if label == "empty-categories":
            for i, entry in enumerate(entries):
                if entry["mechanism"] == "deny-all":
                    add_signed("empty-missing-" + entry["member"][1:], "acknowledgment", token=sign(ah, {**ak, "mechanisms": entries[:i] + entries[i+1:]}, host), expected=ex)
            mediations = [{**entry, "mechanism": {"/command_patterns": "process-mediation", "/network_destinations": "network-mediation"}.get(entry["member"], entry["mechanism"])} for entry in entries]
            add_signed("empty-mediations-accepted", "acknowledgment", token=sign(ah, {**ak, "mechanisms": mediations}, host), expected=ex, valid=True, producer=True)

    # Signed structure and crypto controls isolate each artifact independently.
    for kind, header, payload, key in (("statement", sh, sp, issuer), ("acknowledgment", ah, ap, host)):
        for field in header:
            add_signed(kind + "-missing-header-" + field, kind, token=sign({k: v for k, v in header.items() if k != field}, payload, key), dec=False)
        for field in payload:
            add_signed(kind + "-missing-claim-" + field, kind, token=sign(header, {k: v for k, v in payload.items() if k != field}, key), dec=False)
        for typ in (STATEMENT_TYP, ACK_TYP, "dpop+jwt", "ba+artifact-proof", "ba+signed-response", "ba+budget-window", header["typ"] + "-es256"):
            if typ == header["typ"]:
                continue
            add_signed(kind + "-wrong-type-" + typ, kind, token=sign({**header, "typ": typ}, payload, key), dec=False, family="crypto-controls")
        add_signed(kind + "-extra-header", kind, token=sign({**header, "extra": True}, payload, key), dec=False)
        add_signed(kind + "-extra-claim", kind, token=sign(header, {**payload, "extra": True}, key), dec=False)
        for value in (0, 2, "1"):
            add_signed(kind + "-version-" + repr(value), kind, token=sign(header, {**payload, "v": value}, key), dec=False)
        for field in (f for f in payload if f.endswith("digest")):
            for raw in (bytes(31), bytes(32), bytes(33)):
                add_signed(f"{kind}-{field}-size-{len(raw)}", kind, token=sign(header, {**payload, field: b64(raw)}, key), dec=False)
        for label, raw_h, raw_p in (("header-space", b" " + canonical(header), canonical(payload)), ("payload-space", canonical(header), b" " + canonical(payload)), ("duplicate", canonical(header), canonical(payload)[:-1] + b',"v":1}'), ("float-version", canonical(header), canonical(payload).replace(b'"v":1', b'"v":1.0'))):
            add_signed(kind + "-" + label, kind, token=sign_raw(raw_h, raw_p, key), dec=False)
        add_signed(kind + "-wrong-key", kind, token=sign(header, payload, other), family="crypto-controls")
        token = sign(header, payload, key)
        parts = token.split(".")
        signature = bytearray(un64(parts[2])); signature[32] ^= 1
        add_signed(kind + "-signature-tamper", kind, token=".".join(parts[:2]) + "." + b64(signature), family="crypto-controls")
        for reserved in (False, True):
            eh = {**header, "alg": "ES256", "typ": header["typ"] + ("-es256" if reserved else "")}
            message = (b64(canonical(eh)) + "." + b64(canonical(payload))).encode()
            r, s = decode_dss_signature(p256.sign(message, ec.ECDSA(hashes.SHA256())))
            signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            # Independently verify the real P-256 signature before retaining
            # only its public verification fixture and expected refusal.
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            p256.public_key().verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
            add_signed(kind + "-es256-" + str(reserved).lower(), kind, token=message.decode() + "." + b64(signature), dec=False, family="crypto-controls")

    add_signed("session-base", "session", valid=True, producer=True)
    for field in ("bounds_digest", "statement_digest"):
        missing_args = {k: v for k, v in session_arguments(intent, bounds()).items() if k != field}
        missing_hash = b64(hashlib.sha256(b"BAP2-REQUEST\x00" + canonical([OPERATION, typed(missing_args)])).digest())
        add_signed("session-omitted-argument-" + field, "session", token=sign(ph, {**pp, "ba_req": missing_hash}, holder))
        add_signed("session-missing-intent-" + field, "session", expected={**pe, "intent": {k: v for k, v in intent.items() if k != field}})
    for field, value in (("working_directory", "/work/other"), ("roots", [{"path": "/work", "mode": "write"}]), ("tool_servers", [])):
        add_signed("session-changed-" + field, "session", expected={**pe, "intent": {**intent, field: value}})
    for field, value in (("nonce", "other"), ("htm", "GET"), ("htu", "https://agent.example.test/other"), ("ba_op", "other"), ("ba_inv", INVOCATION[:-1] + "1")):
        add_signed("session-proof-" + field, "session", token=sign(ph, {**pp, field: value}, holder))
    for field in intent:
        mismatch = "different" if field.endswith("digest") or field == "working_directory" else []
        for value, valid in ((session_arguments(intent, bounds())[field], True), (mismatch, False)):
            g = sign(gh, {**gp, "operations": [{"name": OPERATION, "selectors": [{"kind": "equals", "path": [field], "value": value}]}]}, issuer)
            add_signed("session-selector-" + field + ("-match" if valid else "-refused"), "session", token=sign(ph, {**pp, "ath": b64(hashlib.sha256(g.encode()).digest())}, holder), grant_token=g, valid=valid)
    add_signed("session-statement-swap", "session", expected={**pe, "bounds_statement": refreshed, "statement_context": {**se, "nonce": "fresh-challenge", "build_identity": "fresh-build"}}, family="relations")

    # All documents stay within the existing loader's byte ceiling. No fixture
    # serializes a private key; those exist only in this invocation's memory.
    OUT.mkdir(parents=True, exist_ok=True)
    numbers = p256.public_key().public_numbers()
    p256_jwk = {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")), "y": b64(numbers.y.to_bytes(32, "big"))}
    profile["verification_keys"] = [jwk(key) for key in (issuer, holder, host, other)] + [p256_jwk]
    documents = {"profile.json": profile}
    batches, batch = [], []
    for case in cases:
        if batch and len(canonical(batch + [case])) + 1 > 60000:
            batches.append(batch); batch = []
        batch.append(case)
    if batch:
        batches.append(batch)
    for i, values in enumerate(batches):
        documents[f"cases-{i + 1}.json"] = values
    files = []
    for name, value in documents.items():
        data = canonical(value) + b"\n"
        assert len(data) <= 65536, name
        (OUT / name).write_bytes(data)
        files.append({"path": name, "sha256": hashlib.sha256(data).hexdigest()})
    numbers = p256.public_key().public_numbers()
    p256_jwk = {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")), "y": b64(numbers.y.to_bytes(32, "big"))}
    index = {"profile": profile["profile"], "revision": 1, "private_material_tracked": False, "case_count": len(cases),
             "public_key_fingerprints": sorted([b64(hashlib.sha256(canonical(jwk(key))).digest()) for key in (issuer, holder, host, other)] + [b64(hashlib.sha256(canonical(p256_jwk)).digest())]),
             "family_counts": dict(sorted(collections.Counter(case["family"] for case in cases).items())), "files": files}
    data = canonical(index) + b"\n"
    (OUT / "index.json").write_bytes(data)
    print(f"session-bounds corpus: cases={len(cases)} index_sha256={hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
