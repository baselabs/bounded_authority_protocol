"""Pure session policy, issuer statements, and host enforcement acknowledgments.

The caller owns trust selection, policy derivation, atomic replay reservation, and
actual sandbox enforcement. Verified facts never authorize a session.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from typing import Any, TypeVar, cast

from . import v2
from .base64url import base64url_decode, base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import CompactSegments, SigningInput, _parse_compact, assemble_segments
from .ed25519 import (
    _ed25519_verify,
    _import_public_key,
    _strict_gate,
    acceptable_public_key,
    sha256,
)
from .error import Ok, Result, _fail, _require, _unwrap
from .facts import EnvelopeFacts
from .jcs import jcs_encode
from .json_alg import (
    JArray,
    JBool,
    JInt,
    JNull,
    JObject,
    JString,
    Tagged,
    json_decode,
    str_utf8,
    utf8_str,
)
from .jwk import jwk_from_public_key, thumbprint_raw
from .role_attestation import _is_string_or_uri, _is_well_formed, _trying
from .uri import uri_normalize
from .v1 import HistoricalPublicKey

OPERATION = "ba.acp.session.create"
_DOMAIN = b"BAP-SESSION-BOUNDS\x00BOUNDS\x00"
_TYPES = {
    "session_bounds": "ba+session-bounds",
    "enforcement_acknowledgment": "ba+enforcement-acknowledgment",
}
_CATEGORIES = {
    "file_system_roots": "filesystem-mediation",
    "command_patterns": "process-mediation",
    "network_destinations": "network-mediation",
}
_STATEMENT_KEYS = {
    "aud",
    "bounds",
    "bounds_digest",
    "build_identity",
    "decision_id",
    "exp",
    "iat",
    "iss",
    "nbf",
    "nonce",
    "v",
}
_ACK_KEYS = {"ba_inv", "bounds_digest", "iat", "mechanisms", "session_id", "statement_digest", "v"}
_T = TypeVar("_T")


class _Redacted:
    def __repr__(self) -> str:
        return type(self).__name__ + "<redacted>"


@dataclass(frozen=True, repr=False)
class SandboxBounds(_Redacted):
    """Declared filesystem, process, network and optional publication restrictions."""

    file_system_roots: tuple[dict[str, Any], ...]
    command_patterns: tuple[dict[str, Any], ...]
    network_destinations: tuple[str, ...]
    publication: dict[str, Any] | None = None


@dataclass(frozen=True, repr=False)
class BoundsStatement(_Redacted):
    """Issuer statement input binding declared sandbox bounds to a build and window."""

    issuer_key_id: str
    issuer: str
    audience: str
    build_identity: str
    nonce: str
    issued_at: int
    not_before: int
    expires_at: int
    decision_id: str
    sandbox_bounds: SandboxBounds


@dataclass(frozen=True, repr=False)
class ExpectedBoundsStatement(_Redacted):
    """Trusted issuer and explicit statement identities, time and nonce observations."""

    trusted_issuer: HistoricalPublicKey
    issuer: str
    audience: str
    build_identity: str
    nonce: str
    decision_id: str
    evaluation_time: int
    clock_skew: int
    seen_nonces: tuple[str, ...]
    bounds: Bounds | None = None


@dataclass(frozen=True, repr=False)
class SessionContext(_Redacted):
    """Host-selected working directory, roots and tool servers to compare with bounds."""

    working_directory: str
    roots: tuple[dict[str, Any], ...]
    tool_servers: tuple[dict[str, Any], ...]
    bounds: Bounds | None = None


@dataclass(frozen=True, repr=False)
class SessionIntent(_Redacted):
    """Session configuration bound to the declared bounds and statement digests."""

    working_directory: str
    roots: tuple[dict[str, Any], ...]
    tool_servers: tuple[dict[str, Any], ...]
    bounds_digest: bytes
    statement_digest: bytes


@dataclass(frozen=True, repr=False)
class SessionProof(_Redacted):
    """Holder proof input for the major-2 session-creation request."""

    holder_public_key: bytes
    grant_compact: bytes
    proof_id: str
    invocation_id: str
    issued_at: int
    nonce: str
    target_uri: str
    intent: SessionIntent


@dataclass(frozen=True, repr=False)
class ExpectedSession(_Redacted):
    """Trusted grant issuer and expected session intent and bounds-statement context."""

    trusted_issuer: v2.TrustedIssuer
    issuer: str
    audience: str
    target_uri: str
    invocation_id: str
    proof_max_age: int
    intent: SessionIntent
    bounds_statement: bytes
    statement_context: ExpectedBoundsStatement


@dataclass(frozen=True, repr=False)
class EnforcementAcknowledgment(_Redacted):
    """Host acknowledgment claims binding a session to stated enforcement mechanisms."""

    host_key_id: str
    bounds_digest: bytes
    statement_digest: bytes
    invocation_id: str
    session_id: str
    issued_at: int
    mechanisms: tuple[dict[str, Any], ...]


@dataclass(frozen=True, repr=False)
class ExpectedAcknowledgment(_Redacted):
    """Trusted host and explicit session, statement and configuration bindings."""

    trusted_host: HistoricalPublicKey
    invocation_id: str
    session_id: str
    bounds_statement: bytes
    statement_context: ExpectedBoundsStatement
    session_context: SessionContext


@dataclass(frozen=True, repr=False)
class DecodedBoundsStatement(_Redacted):
    """Unverified parsed bounds statement and its bound digest."""

    version: int
    issuer_key_id: str
    issuer: str
    audience: str
    build_identity: str
    nonce: str
    issued_at: int
    not_before: int
    expires_at: int
    decision_id: str
    sandbox_bounds: SandboxBounds
    bounds_digest: bytes
    verification: str = field(default="not_evaluated", init=False)


@dataclass(frozen=True, repr=False)
class BoundsStatementFacts(_Redacted):
    """Verified bounds-statement bindings; no live enforcement or authorization claim."""

    version: int
    issuer_key_id: str
    issuer_key_fingerprint: bytes
    issuer: str
    audience: str
    build_identity: str
    nonce: str
    issued_at: int
    not_before: int
    expires_at: int
    decision_id: str
    sandbox_bounds: SandboxBounds
    bounds_digest: bytes
    statement_digest: bytes
    verification: str = field(default="signature_and_binding", init=False)
    trust: str = field(default="not_evaluated", init=False)


@dataclass(frozen=True, repr=False)
class DecodedEnforcementAcknowledgment(_Redacted):
    """Unverified parsed host acknowledgment claims."""

    version: int
    host_key_id: str
    bounds_digest: bytes
    statement_digest: bytes
    invocation_id: str
    session_id: str
    issued_at: int
    mechanisms: tuple[dict[str, Any], ...]
    verification: str = field(default="not_evaluated", init=False)


@dataclass(frozen=True, repr=False)
class EnforcementAcknowledgmentFacts(_Redacted):
    """Verified host acknowledgment bindings; enforcement remains the host responsibility."""

    version: int
    host_key_id: str
    host_key_fingerprint: bytes
    bounds_digest: bytes
    statement_digest: bytes
    invocation_id: str
    session_id: str
    issued_at: int
    mechanisms: tuple[dict[str, Any], ...]
    verification: str = field(default="signature_and_binding", init=False)
    trust: str = field(default="not_evaluated", init=False)


def _limits(value: Bounds | None) -> Bounds:
    _require(value is None or isinstance(value, Bounds))
    return _unwrap(coerce_bounds(MAXIMUM_BOUNDS if value is None else value))


def _record(value: Any, cls: type[Any]) -> None:
    _require(type(value) is cls)
    members = cast(dict[str, object], vars(value))
    _require(set(members) == {f.name for f in fields(cls)})


def _text(value: Any, maximum: int, nonempty: bool = True) -> str:
    _require(isinstance(value, str) and _is_well_formed(value))
    _require((not nonempty or len(value) > 0) and len(_unwrap(str_utf8(value))) <= maximum)
    return cast(str, value)


def _integer(value: Any, b: Bounds) -> int:
    _require(type(value) is int and abs(value) <= _unwrap(bounds_resolve(b, "integer_magnitude")))
    return cast(int, value)


def _identifier(value: Any, b: Bounds) -> str:
    value = _text(value, _unwrap(bounds_resolve(b, "identifier_bytes")))
    _require(_is_string_or_uri(value))
    return cast(str, value)


def _opaque(value: Any, b: Bounds) -> str:
    value = _text(value, _unwrap(bounds_resolve(b, "identifier_bytes")))
    _require(all(ord(c) >= 32 and not 127 <= ord(c) <= 159 for c in value))
    return cast(str, value)


def _kid(value: Any, b: Bounds) -> str:
    value = _text(value, _unwrap(bounds_resolve(b, "kid_bytes")))
    _require(re.fullmatch(r"[A-Za-z0-9._~-]+", value))
    return cast(str, value)


def _uuid(value: Any) -> str:
    _require(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", value
        )
    )
    return cast(str, value)


def _digest(value: Any) -> bytes:
    _require(type(value) is bytes and len(value) == 32 and value != bytes(32))
    return cast(bytes, value)


def _raw_digest(value: Any) -> bytes:
    _require(isinstance(value, str))
    return _digest(_unwrap(base64url_decode(_unwrap(str_utf8(value)), 32)))


def _b64(value: bytes) -> str:
    return _unwrap(utf8_str(_unwrap(base64url_encode(value))))


def _closed(value: Any, keys: set[str]) -> dict[str, Any]:
    _require(type(value) is dict and set(value) == keys)
    return cast(dict[str, Any], value)


def _sequence(value: Any, maximum: int) -> list[Any]:
    _require(isinstance(value, (list, tuple)))
    items = cast(list[Any], value)
    _require(len(items) <= maximum)
    return list(items)


def _typed(value: Any, b: Bounds) -> Tagged:
    count = 0

    def walk(v: Any, depth: int) -> Tagged:
        nonlocal count
        count += 1
        _require(
            count <= _unwrap(bounds_resolve(b, "total_nodes"))
            and depth <= _unwrap(bounds_resolve(b, "depth"))
        )
        if type(v) is dict:
            members = cast(dict[object, object], v)
            _require(
                depth < _unwrap(bounds_resolve(b, "depth"))
                and len(members) <= _unwrap(bounds_resolve(b, "object_members"))
            )
            return JObject(
                {
                    _text(k, _unwrap(bounds_resolve(b, "key_bytes")), False): walk(x, depth + 1)
                    for k, x in members.items()
                }
            )
        if isinstance(v, (list, tuple)):
            _require(depth < _unwrap(bounds_resolve(b, "depth")))
            return JArray(
                tuple(
                    walk(x, depth + 1)
                    for x in _sequence(v, _unwrap(bounds_resolve(b, "array_items")))
                )
            )
        if isinstance(v, str):
            return JString(
                _unwrap(str_utf8(_text(v, _unwrap(bounds_resolve(b, "string_bytes")), False)))
            )
        if type(v) is int:
            return JInt(_integer(v, b))
        if type(v) is bool:
            return JBool(v)
        if v is None:
            return JNull()
        return _fail()

    return walk(value, 0)


def _native(value: Tagged) -> Any:
    if isinstance(value, JObject):
        return {k: _native(v) for k, v in value.v.items()}
    if isinstance(value, JArray):
        return [_native(v) for v in value.v]
    if isinstance(value, JString):
        return _unwrap(utf8_str(value.v))
    if isinstance(value, JNull):
        return None
    return value.v


def _encode(value: Any, b: Bounds) -> bytes:
    result = _unwrap(jcs_encode(_typed(value, b), b))
    _require(len(result) <= _unwrap(bounds_resolve(b, "json_bytes")))
    return result


def _path(value: Any, b: Bounds) -> str:
    value = _text(value, _unwrap(bounds_resolve(b, "string_bytes")))
    _require(
        value.startswith("/")
        and "\\" not in value
        and all(ord(c) >= 32 and ord(c) != 127 for c in value)
    )
    if value != "/":
        parts = value[1:].split("/")
        _require(
            len(parts) <= _unwrap(bounds_resolve(b, "path_segments"))
            and all(p not in ("", ".", "..") for p in parts)
        )
    return cast(str, value)


def _destination(value: Any, b: Bounds) -> str:
    value = _text(value, _unwrap(bounds_resolve(b, "uri_bytes")))
    _require(_unwrap(uri_normalize(_unwrap(str_utf8(value)), b)) == _unwrap(str_utf8(value)))
    _require(
        "*" not in value
        and not re.match(r"https://\[v[0-9a-f]+\.", value, re.I)
        and not re.match(r"https://\[[^\]]*%", value)
    )
    return cast(str, value)


def _argument(value: Any, b: Bounds) -> str:
    value = _text(value, _unwrap(bounds_resolve(b, "string_bytes")), False)
    _require("\x00" not in value)
    return cast(str, value)


def _roots(value: Any, b: Bounds) -> list[dict[str, Any]]:
    roots = _sequence(value, min(64, _unwrap(bounds_resolve(b, "array_items"))))
    for root in roots:
        _closed(root, {"path", "mode"})
        _path(root["path"], b)
        _require(root["mode"] in ("read", "write"))
    _require(len({r["path"] for r in roots}) == len(roots))
    return sorted(roots, key=lambda r: _unwrap(str_utf8(r["path"])))


def _policy(p: SandboxBounds, b: Bounds) -> dict[str, Any]:
    _record(p, SandboxBounds)
    roots = _roots(p.file_system_roots, b)
    commands = _sequence(p.command_patterns, min(64, _unwrap(bounds_resolve(b, "array_items"))))
    for command in commands:
        _closed(command, {"executable", "arguments"})
        _path(command["executable"], b)
        args = _sequence(command["arguments"], _unwrap(bounds_resolve(b, "array_items")))
        for i, arg in enumerate(args):
            if i == len(args) - 1 and arg == {"rest": True}:
                _require(type(arg) is dict and type(arg["rest"]) is bool)
            else:
                _argument(arg, b)
    encoded_commands = [_encode(c, b) for c in commands]
    _require(len(set(encoded_commands)) == len(commands))
    commands = [
        c for _, c in sorted(zip(encoded_commands, commands, strict=True), key=lambda pair: pair[0])
    ]
    destinations = [
        _destination(v, b)
        for v in _sequence(
            p.network_destinations, min(64, _unwrap(bounds_resolve(b, "array_items")))
        )
    ]
    _require(len(set(destinations)) == len(destinations))
    result: dict[str, Any] = {
        "file_system_roots": roots,
        "command_patterns": commands,
        "network_destinations": sorted(destinations, key=lambda value: _unwrap(str_utf8(value))),
    }
    if p.publication is not None:
        publication = _closed(p.publication, {"broker"})
        _destination(publication["broker"], b)
        result["publication"] = publication
    _require(
        4 + len(roots) + len(commands) + len(destinations) + int(p.publication is not None)
        <= _unwrap(bounds_resolve(b, "array_items"))
    )
    _encode(result, b)
    return result


def _policy_from_wire(value: Any, b: Bounds) -> SandboxBounds:
    _require(type(value) is dict)
    keys = {"file_system_roots", "command_patterns", "network_destinations"}
    _require(
        set(value) in (keys, keys | {"publication"})
        and ("publication" not in value or value["publication"] is not None)
    )
    for name in keys:
        _sequence(value[name], _unwrap(bounds_resolve(b, "array_items")))
    p = SandboxBounds(
        tuple(value["file_system_roots"]),
        tuple(value["command_patterns"]),
        tuple(value["network_destinations"]),
        value.get("publication"),
    )
    _require(_policy(p, b) == value)
    return p


def _covered(path: str, mode: str, roots: list[dict[str, Any]]) -> bool:
    return any(
        (mode == "read" or r["mode"] == "write")
        and (r["path"] == "/" or path == r["path"] or path.startswith(r["path"] + "/"))
        for r in roots
    )


def _context(c: SessionContext | SessionIntent, b: Bounds) -> dict[str, Any]:
    _path(c.working_directory, b)
    roots = _roots(c.roots, b)
    _require(_covered(c.working_directory, "read", roots))
    servers = _sequence(c.tool_servers, min(64, _unwrap(bounds_resolve(b, "array_items"))))
    for server in servers:
        _require(type(server) is dict)
        if "type" in server:
            _closed(server, {"type", "name", "url", "headers"})
            _require(server["type"] in ("http", "sse") and server["headers"] == [])
            _destination(server["url"], b)
        else:
            _closed(server, {"name", "command", "args", "env"})
            _require(server["env"] == [])
            _path(server["command"], b)
            for arg in _sequence(server["args"], _unwrap(bounds_resolve(b, "array_items"))):
                _argument(arg, b)
        _opaque(server["name"], b)
    _require(len({s["name"] for s in servers}) == len(servers))
    result = {
        "working_directory": c.working_directory,
        "roots": roots,
        "tool_servers": sorted(servers, key=lambda s: _unwrap(str_utf8(s["name"]))),
    }
    _encode(result, b)
    return result


def _command_matches(pattern: dict[str, Any], server: dict[str, Any]) -> bool:
    expected, actual = pattern["arguments"], server["args"]
    trailing = bool(expected and expected[-1] == {"rest": True})
    prefix = expected[:-1] if trailing else expected
    return bool(
        pattern["executable"] == server["command"]
        and list(actual[: len(prefix)]) == list(prefix)
        and (trailing or len(actual) == len(prefix))
    )


def _contains(policy: dict[str, Any], context: dict[str, Any]) -> bool:
    roots = policy["file_system_roots"]
    if not _covered(context["working_directory"], "read", roots) or not all(
        _covered(r["path"], r["mode"], roots) for r in context["roots"]
    ):
        return False
    for server in context["tool_servers"]:
        if "type" in server:
            if server["url"] not in policy["network_destinations"]:
                return False
        elif not _covered(server["command"], "read", roots) or not any(
            _command_matches(p, server) for p in policy["command_patterns"]
        ):
            return False
    return True


def canonical_bounds(policy: SandboxBounds, bounds: Bounds | None = None) -> Result[bytes]:
    """Validate declared sandbox restrictions and return their canonical JSON bytes."""

    def body() -> bytes:
        b = _limits(bounds)
        return _encode(_policy(policy, b), b)

    return _trying(body)


def _policy_digest(policy: dict[str, Any], b: Bounds) -> bytes:
    data = _encode(policy, b)
    return _unwrap(sha256(_DOMAIN, len(data).to_bytes(8, "big"), data))


def bounds_digest(policy: SandboxBounds, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash canonical sandbox bounds under the session-bounds domain separator."""

    def body() -> bytes:
        b = _limits(bounds)
        return _policy_digest(_policy(policy, b), b)

    return _trying(body)


def within_bounds(policy: SandboxBounds, context: SessionContext) -> bool:
    """Compare a proposed session configuration with explicit declared sandbox restrictions."""

    def body() -> bool:
        _record(context, SessionContext)
        b = _limits(context.bounds)
        return _contains(_policy(policy, b), _context(context, b))

    result = _trying(body)
    return isinstance(result, Ok) and result.value


def session_arguments(intent: SessionIntent, bounds: Bounds | None = None) -> Result[Tagged]:
    """Construct the closed typed arguments for the session-creation request."""

    def body() -> Tagged:
        _record(intent, SessionIntent)
        b = _limits(bounds)
        value = _context(intent, b)
        value.update(
            bounds_digest=_b64(_digest(intent.bounds_digest)),
            statement_digest=_b64(_digest(intent.statement_digest)),
        )
        _encode(value, b)
        return _typed(value, b)

    return _trying(body)


def _mechanisms(value: Any, b: Bounds, ordered: bool) -> tuple[dict[str, Any], ...]:
    entries = _sequence(value, _unwrap(bounds_resolve(b, "array_items")))
    allowed = set(_CATEGORIES.values()) | {"publication-broker", "deny-all"}
    for entry in entries:
        _closed(entry, {"member", "mechanism"})
        member = _text(entry["member"], _unwrap(bounds_resolve(b, "string_bytes")))
        _require(isinstance(entry["mechanism"], str) and entry["mechanism"] in allowed)
        _require(
            member in ("/publication", "/publication/broker")
            or re.fullmatch(
                r"/(file_system_roots|command_patterns|network_destinations)(/(0|[1-9][0-9]*))?",
                member,
            )
        )
    result = sorted(entries, key=lambda e: _unwrap(str_utf8(e["member"])))
    _require(
        len({e["member"] for e in result}) == len(result) and (not ordered or result == entries)
    )
    _encode(result, b)
    return tuple(result)


def _coverage(entries: tuple[dict[str, Any], ...], policy: dict[str, Any]) -> bool:
    required: dict[str, set[str]] = {}
    for category, mechanism in _CATEGORIES.items():
        values = policy[category]
        required["/" + category] = {mechanism} if values else {mechanism, "deny-all"}
        required.update({f"/{category}/{i}": {mechanism} for i in range(len(values))})
    required["/publication"] = {"publication-broker"} if "publication" in policy else {"deny-all"}
    if "publication" in policy:
        required["/publication/broker"] = {"publication-broker"}
    return len(entries) == len(required) and all(
        e["mechanism"] in required.get(e["member"], set()) for e in entries
    )


def _statement_fields(kid: Any, c: dict[str, Any], b: Bounds) -> dict[str, Any]:
    _kid(kid, b)
    for name in ("iss", "aud", "decision_id"):
        _identifier(c[name], b)
    _text(c["build_identity"], _unwrap(bounds_resolve(b, "identifier_bytes")))
    _text(c["nonce"], _unwrap(bounds_resolve(b, "nonce_bytes")))
    for name in ("iat", "nbf", "exp"):
        _integer(c[name], b)
    _require(c["iat"] < c["exp"] and c["nbf"] < c["exp"])
    return {
        "version": 1,
        "issuer_key_id": kid,
        "issuer": c["iss"],
        "audience": c["aud"],
        "build_identity": c["build_identity"],
        "nonce": c["nonce"],
        "issued_at": c["iat"],
        "not_before": c["nbf"],
        "expires_at": c["exp"],
        "decision_id": c["decision_id"],
        "sandbox_bounds": _policy_from_wire(c["bounds"], b),
        "bounds_digest": _raw_digest(c["bounds_digest"]),
    }


def _ack_fields(kid: Any, c: dict[str, Any], b: Bounds) -> dict[str, Any]:
    return {
        "version": 1,
        "host_key_id": _kid(kid, b),
        "bounds_digest": _raw_digest(c["bounds_digest"]),
        "statement_digest": _raw_digest(c["statement_digest"]),
        "invocation_id": _uuid(c["ba_inv"]),
        "session_id": _opaque(c["session_id"], b),
        "issued_at": _integer(c["iat"], b),
        "mechanisms": _mechanisms(c["mechanisms"], b, True),
    }


def _projected(signing: SigningInput, b: Bounds) -> None:
    for segment in (signing.protected_segment, signing.payload_segment):
        _require(
            type(segment) is bytes
            and 0 < len(segment) <= _unwrap(bounds_resolve(b, "encoded_segment_bytes"))
        )
        _unwrap(base64url_decode(segment, _unwrap(bounds_resolve(b, "decoded_segment_bytes"))))
    _require(
        _unwrap(bounds_resolve(b, "decoded_segment_bytes")) >= 64
        and _unwrap(bounds_resolve(b, "encoded_segment_bytes")) >= 86
    )
    size = len(signing.protected_segment) + len(signing.payload_segment) + 88
    _require(
        size
        <= min(
            _unwrap(bounds_resolve(b, "compact_bytes")), _unwrap(bounds_resolve(b, "anchor_bytes"))
        )
    )


def _signing(kind: str, kid: str, claims: dict[str, Any], b: Bounds) -> SigningInput:
    result = SigningInput(
        kind,
        _unwrap(base64url_encode(_encode({"alg": "EdDSA", "kid": kid, "typ": _TYPES[kind]}, b))),
        _unwrap(base64url_encode(_encode(claims, b))),
    )
    _projected(result, b)
    return result


def bounds_statement_signing_input(
    value: BoundsStatement, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Validate bounds-statement claims and return exact JWS signing input."""

    def body() -> SigningInput:
        _record(value, BoundsStatement)
        b = _limits(bounds)
        policy = _policy(value.sandbox_bounds, b)
        claims = {
            "v": 1,
            "iss": value.issuer,
            "aud": value.audience,
            "build_identity": value.build_identity,
            "nonce": value.nonce,
            "iat": value.issued_at,
            "nbf": value.not_before,
            "exp": value.expires_at,
            "decision_id": value.decision_id,
            "bounds": policy,
            "bounds_digest": _b64(_policy_digest(policy, b)),
        }
        _statement_fields(value.issuer_key_id, claims, b)
        return _signing("session_bounds", value.issuer_key_id, claims, b)

    return _trying(body)


def enforcement_acknowledgment_signing_input(
    value: EnforcementAcknowledgment, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Validate host acknowledgment claims and return exact JWS signing input."""

    def body() -> SigningInput:
        _record(value, EnforcementAcknowledgment)
        b = _limits(bounds)
        claims = {
            "v": 1,
            "bounds_digest": _b64(_digest(value.bounds_digest)),
            "statement_digest": _b64(_digest(value.statement_digest)),
            "ba_inv": value.invocation_id,
            "session_id": value.session_id,
            "iat": value.issued_at,
            "mechanisms": _mechanisms(value.mechanisms, b, False),
        }
        _ack_fields(value.host_key_id, claims, b)
        return _signing("enforcement_acknowledgment", value.host_key_id, claims, b)

    return _trying(body)


def _parse(kind: str, compact: bytes, b: Bounds) -> tuple[CompactSegments, dict[str, Any]]:
    _require(
        type(compact) is bytes and 0 < len(compact) <= _unwrap(bounds_resolve(b, "anchor_bytes"))
    )
    segments = compact.split(b".")
    _require(len(segments) == 3)
    for segment in segments:
        _require(0 < len(segment) <= _unwrap(bounds_resolve(b, "encoded_segment_bytes")))
        _unwrap(base64url_decode(segment, _unwrap(bounds_resolve(b, "decoded_segment_bytes"))))
    parsed = _parse_compact(compact, b)
    h, p = (
        _unwrap(json_decode(parsed.protected_bytes, b)),
        _unwrap(json_decode(parsed.payload_bytes, b)),
    )
    _require(
        _unwrap(jcs_encode(h, b)) == parsed.protected_bytes
        and _unwrap(jcs_encode(p, b)) == parsed.payload_bytes
    )
    header = _closed(_native(h), {"alg", "kid", "typ"})
    _require(header["alg"] == "EdDSA" and header["typ"] == _TYPES[kind])
    claims = _closed(_native(p), _STATEMENT_KEYS if kind == "session_bounds" else _ACK_KEYS)
    _require(type(claims["v"]) is int and claims["v"] == 1)
    values = (
        _statement_fields(header["kid"], claims, b)
        if kind == "session_bounds"
        else _ack_fields(header["kid"], claims, b)
    )
    return parsed, values


def _assemble(kind: str, value: SigningInput, signature: bytes, b: Bounds) -> bytes:
    _record(value, SigningInput)
    _require(value.kind == kind and type(signature) is bytes and len(signature) == 64)
    # The strict byte gate applies the same canonical-point rule to R and A;
    # passing R in both positions checks only the signature's encoding here.
    _require(_strict_gate(signature, signature[:32]))
    _projected(value, b)
    compact = _unwrap(assemble_segments(value, signature))
    _parse(kind, compact, b)
    return compact


def assemble_bounds_statement(
    value: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate a bounds statement using a supplied signature."""

    return _trying(lambda: _assemble("session_bounds", value, signature, _limits(bounds)))


def assemble_enforcement_acknowledgment(
    value: SigningInput, signature: bytes, bounds: Bounds | None = None
) -> Result[bytes]:
    """Assemble and revalidate a host acknowledgment using a supplied signature."""

    return _trying(
        lambda: _assemble("enforcement_acknowledgment", value, signature, _limits(bounds))
    )


def decode_bounds_statement(
    compact: bytes, bounds: Bounds | None = None
) -> Result[DecodedBoundsStatement]:
    """Parse a bounds statement without evaluating its signature or trust."""

    return _trying(
        lambda: DecodedBoundsStatement(**_parse("session_bounds", compact, _limits(bounds))[1])
    )


def decode_enforcement_acknowledgment(
    compact: bytes, bounds: Bounds | None = None
) -> Result[DecodedEnforcementAcknowledgment]:
    """Parse a host acknowledgment without evaluating its signature or trust."""

    return _trying(
        lambda: DecodedEnforcementAcknowledgment(
            **_parse("enforcement_acknowledgment", compact, _limits(bounds))[1]
        )
    )


def _historical(key: HistoricalPublicKey, b: Bounds) -> None:
    _record(key, HistoricalPublicKey)
    _kid(key.key_id, b)
    _require(
        type(key.public_key) is bytes
        and len(key.public_key) == _unwrap(bounds_resolve(b, "public_key_bytes"))
        and acceptable_public_key(key.public_key)
    )
    _integer(key.valid_from, b)
    if key.valid_before is not None:
        _integer(key.valid_before, b)
        _require(key.valid_before > key.valid_from)


def _signature(parsed: CompactSegments, key: HistoricalPublicKey) -> bytes:
    fingerprint = _unwrap(thumbprint_raw(_unwrap(jwk_from_public_key(key.public_key))))
    imported = _import_public_key(key.public_key)
    _require(_ed25519_verify(parsed.signing_input, parsed.signature, imported))
    return fingerprint


def _window(iat: int, key: HistoricalPublicKey) -> bool:
    return iat >= key.valid_from and (key.valid_before is None or iat < key.valid_before)


def _statement(compact: bytes, e: ExpectedBoundsStatement) -> BoundsStatementFacts:
    _record(e, ExpectedBoundsStatement)
    b = _limits(e.bounds)
    _historical(e.trusted_issuer, b)
    for identifier in (e.issuer, e.audience, e.decision_id):
        _identifier(identifier, b)
    _text(e.build_identity, _unwrap(bounds_resolve(b, "identifier_bytes")))
    _text(e.nonce, _unwrap(bounds_resolve(b, "nonce_bytes")))
    _integer(e.evaluation_time, b)
    _require(
        type(e.clock_skew) is int and 0 <= e.clock_skew <= _unwrap(bounds_resolve(b, "clock_skew"))
    )
    seen = [
        _text(v, _unwrap(bounds_resolve(b, "nonce_bytes")))
        for v in _sequence(e.seen_nonces, _unwrap(bounds_resolve(b, "array_items")))
    ]
    _require(len(set(seen)) == len(seen) and e.nonce not in seen)
    parsed, f = _parse("session_bounds", compact, b)
    _require(f["issuer_key_id"] == e.trusted_issuer.key_id)
    for name in ("issuer", "audience", "build_identity", "nonce", "decision_id"):
        _require(f[name] == getattr(e, name))
    _require(
        f["issued_at"] <= e.evaluation_time + e.clock_skew
        and f["not_before"] <= e.evaluation_time + e.clock_skew
        and f["expires_at"] > e.evaluation_time - e.clock_skew
    )
    _require(
        _window(f["issued_at"], e.trusted_issuer)
        and f["bounds_digest"] == _policy_digest(_policy(f["sandbox_bounds"], b), b)
    )
    return BoundsStatementFacts(
        **f,
        issuer_key_fingerprint=_signature(parsed, e.trusted_issuer),
        statement_digest=_unwrap(sha256(compact)),
    )


def check_bounds_statement(
    compact: bytes, expected: ExpectedBoundsStatement
) -> Result[BoundsStatementFacts]:
    """Verify statement signature, identities, validity window and supplied nonce history."""

    return _trying(lambda: _statement(compact, expected))


def check_enforcement_acknowledgment(
    compact: bytes, expected: ExpectedAcknowledgment
) -> Result[EnforcementAcknowledgmentFacts]:
    """Verify host signature and session, statement and enforcement-mechanism bindings."""

    def body() -> EnforcementAcknowledgmentFacts:
        _record(expected, ExpectedAcknowledgment)
        statement = _statement(expected.bounds_statement, expected.statement_context)
        b = _limits(expected.statement_context.bounds)
        _record(expected.session_context, SessionContext)
        _limits(expected.session_context.bounds)
        policy = _policy(statement.sandbox_bounds, b)
        _require(_contains(policy, _context(expected.session_context, b)))
        _historical(expected.trusted_host, b)
        _uuid(expected.invocation_id)
        _opaque(expected.session_id, b)
        parsed, f = _parse("enforcement_acknowledgment", compact, b)
        _require(
            f["host_key_id"] == expected.trusted_host.key_id
            and _window(f["issued_at"], expected.trusted_host)
        )
        _require(
            f["bounds_digest"] == statement.bounds_digest
            and f["statement_digest"] == statement.statement_digest
        )
        _require(
            f["invocation_id"] == expected.invocation_id and f["session_id"] == expected.session_id
        )
        _require(_coverage(f["mechanisms"], policy))
        return EnforcementAcknowledgmentFacts(
            **f, host_key_fingerprint=_signature(parsed, expected.trusted_host)
        )

    return _trying(body)


def session_proof_signing_input(
    value: SessionProof, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Validate the holder session proof and return exact JWS signing input."""

    def body() -> SigningInput:
        _record(value, SessionProof)
        b = _limits(bounds)
        _text(value.nonce, _unwrap(bounds_resolve(b, "nonce_bytes")))
        _unwrap(v2.decode_grant(value.grant_compact, b))
        args = _unwrap(session_arguments(value.intent, b))
        return _unwrap(
            v2.proof_signing_input(
                v2.ProofProducer(
                    holder_public_key=value.holder_public_key,
                    proof_id=value.proof_id,
                    method="POST",
                    target_uri=value.target_uri,
                    issued_at=value.issued_at,
                    invocation_id=value.invocation_id,
                    operation=OPERATION,
                    grant_compact=value.grant_compact,
                    cast_arguments=args,
                    nonce=value.nonce,
                ),
                b,
            )
        )

    return _trying(body)


def check_session_proof(
    grant: bytes, proof: bytes, expected: ExpectedSession
) -> Result[EnvelopeFacts]:
    """Verify the session request proof and its bounds statement under explicit context."""

    def body() -> EnvelopeFacts:
        _record(expected, ExpectedSession)
        statement = _statement(expected.bounds_statement, expected.statement_context)
        b = _limits(expected.statement_context.bounds)
        args = _unwrap(session_arguments(expected.intent, b))
        _require(
            expected.intent.bounds_digest == statement.bounds_digest
            and expected.intent.statement_digest == statement.statement_digest
        )
        _require(_contains(_policy(statement.sandbox_bounds, b), _context(expected.intent, b)))
        context = v2.ExpectedRequest(
            expected.trusted_issuer,
            expected.issuer,
            expected.audience,
            "POST",
            expected.target_uri,
            expected.invocation_id,
            OPERATION,
            args,
            expected.statement_context.evaluation_time,
            expected.statement_context.clock_skew,
            expected.proof_max_age,
            v2.NonceRequired(statement.nonce),
            b,
        )
        return _unwrap(v2.check_envelope(grant, proof, context))

    return _trying(body)
