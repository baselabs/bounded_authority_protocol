# SPDX-License-Identifier: Apache-2.0
"""Exact approval documents and passkey answers."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from typing import TypeVar

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from . import v1, v2, v3
from .base64url import base64url_decode, base64url_encode
from .bounds import MAXIMUM_BOUNDS, Bounds, bounds_resolve, coerce_bounds
from .compact import SigningInput
from .error import InvalidError, Ok, Result, _fail, _require, _unwrap, err
from .facts import GrantDecoded
from .jcs import jcs_encode
from .json_alg import JArray, JBool, JInt, JNull, JObject, JString, Tagged, json_decode, str_utf8
from .selector import SelAll, Selector, SelEquals, _parse_path, parse_selector, selector_matches

_DOCUMENT = "io.bounded-authority/approval-document"
_ANSWER = "io.bounded-authority/approval-answer"
_DOCUMENT_MEMBERS = (
    "v profile context requester initiator basis profile_revision grant effects form expires_at"
)
_DOCUMENT_DOMAIN = b"BAP-APPROVAL-DOCUMENT\0DOCUMENT\0"
_CHALLENGE_DOMAIN = b"BAP-APPROVAL-DOCUMENT\0CHALLENGE\0"
_T = TypeVar("_T")
_REQUEST_DIGESTS: dict[int, Callable[[str, Tagged, Bounds | None], Result[bytes]]] = {
    1: v1.request_digest,
    2: v2.request_digest,
    3: v3.request_digest,
}


@dataclass(frozen=True, repr=False)
class Context:
    """Exact document context supplied by the host."""

    domain: str
    environment: str
    realm: str
    application: str


@dataclass(frozen=True, repr=False)
class Cap:
    """A standing grant cap to be enforced by the caller."""

    window_seconds: int
    max_count: int | None
    sum_path: tuple[str, ...] | None
    max_sum: int | None
    distinct_path: tuple[str, ...] | None
    max_distinct: int | None
    release_on_final_result: bool


@dataclass(frozen=True, repr=False)
class Document:
    """The proposed grant, in its exact payload bytes, and its approval terms."""

    context: Context
    requester: str
    initiator: str | None
    basis: tuple[str, str]
    profile_revision: str
    grant: bytes
    effects: tuple[tuple[str, bytes | None], ...]
    form: tuple[str, bytes | Cap | None]
    expires_at: int


@dataclass(frozen=True, repr=False)
class GrantTerms:
    """Decoded grant terms, without a JWS header."""

    version: int
    issuer: str
    grant_id: str
    audiences: tuple[str, ...]
    issued_at: int
    not_before: int
    expires_at: int
    holder_thumbprint: bytes
    operations: tuple[JObject, ...]


@dataclass(frozen=True, repr=False)
class Challenge:
    """Inputs to one expected WebAuthn ceremony."""

    document_digest: bytes
    case_id: str
    revision: int
    slot: str
    role: str
    action: str
    nonce: bytes


@dataclass(frozen=True, repr=False)
class Answer:
    """Original assertion buffers and the ceremony nonce, all as raw bytes."""

    nonce: bytes
    credential_id: bytes
    authenticator_data: bytes
    client_data_json: bytes
    signature: bytes


@dataclass(frozen=True, repr=False)
class ES256Key:
    """A caller-trusted uncompressed P-256 public key."""

    point: bytes


@dataclass(frozen=True, repr=False)
class RS256Key:
    """A caller-trusted RSA modulus and public exponent."""

    modulus: bytes
    exponent: int


@dataclass(frozen=True, repr=False)
class Credential:
    """One registered passkey selected by the caller."""

    credential_id: bytes
    person: str
    public_key: ES256Key | RS256Key
    valid_from: int
    valid_before: int | None


@dataclass(frozen=True, repr=False)
class ExpectedAnswer:
    """Trusted credential and required answer context."""

    context: Context
    case_id: str
    revision: int
    slot: str
    role: str
    action: str
    person: str
    nonce: bytes
    rp_id: str
    origin: str
    time: int
    separation: str
    credential: Credential | None
    bounds: Bounds | None = None


@dataclass(frozen=True, repr=False)
class AnswerFacts:
    """Authenticated choice and ceremony bindings for caller policy."""

    version: int
    document_digest: bytes
    context: Context
    case_id: str
    revision: int
    slot: str
    role: str
    action: str
    nonce: bytes
    person: str
    credential_id: bytes
    rp_id: str
    origin: str
    sign_count: int
    backup_eligible: bool
    backed_up: bool
    grant_id: str
    trust: str = "not_evaluated"


def _trying(fn: Callable[[], _T]) -> Result[_T]:
    try:
        return Ok(fn())
    except InvalidError:
        return err()


def _bounds(value: Bounds | None) -> Bounds:
    return _unwrap(coerce_bounds(MAXIMUM_BOUNDS if value is None else value))


def _limit(bounds: Bounds, name: str) -> int:
    return _unwrap(bounds_resolve(bounds, name))


def _string(value: object) -> str:
    if not isinstance(value, JString):
        _fail()
    return value.v.decode("utf-8")


def _identifier(value: str, bounds: Bounds) -> str:
    encoded = _unwrap(str_utf8(value))
    _require(1 <= len(encoded) <= _limit(bounds, "identifier_bytes"))
    _require(all(byte >= 32 and byte != 127 for byte in encoded))
    return value


def _tag(value: str) -> JString:
    return JString(_unwrap(str_utf8(value)))


def _num(value: object) -> int:
    if not isinstance(value, JInt):
        _fail()
    return value.v


def _int(value: object, bounds: Bounds) -> int:
    if type(value) is not int or abs(value) > _limit(bounds, "integer_magnitude"):
        _fail()
    return value


def _object(value: object, keys: str) -> dict[str, Tagged]:
    if not isinstance(value, JObject) or set(value.v) != set(keys.split()):
        _fail()
    return value.v


def _array(value: object) -> tuple[Tagged, ...]:
    if not isinstance(value, JArray):
        _fail()
    return value.v


def _canonical(value: bytes, bounds: Bounds) -> JObject:
    tagged = _unwrap(json_decode(value, bounds))
    if not isinstance(tagged, JObject) or _unwrap(jcs_encode(tagged, bounds)) != value:
        _fail()
    return tagged


def _bytes(value: object, minimum: int, maximum: int) -> bytes:
    if not isinstance(value, JString):
        _fail()
    result = _unwrap(base64url_decode(value.v, maximum))
    _require(len(result) >= minimum)
    return result


def _digest(value: object) -> bytes:
    if type(value) is not bytes or len(value) != 32 or not any(value):
        _fail()
    return value


def _unhash(value: object) -> bytes:
    return _digest(_bytes(value, 32, 32))


def _b64(value: bytes) -> bytes:
    return _unwrap(base64url_encode(value))


def _payload(value: JObject, bounds: Bounds) -> tuple[bytes, GrantDecoded]:
    payload = _unwrap(jcs_encode(value, bounds))
    _require(len(payload) <= _limit(bounds, "decoded_segment_bytes"))
    _require((4 * len(payload) + 2) // 3 <= _limit(bounds, "encoded_segment_bytes"))
    major = _num(value.v.get("v"))
    if major == 1:
        terms = v1._approval_grant_payload(value, bounds)
    elif major == 2:
        terms = v2._approval_grant_payload(value, bounds)
    elif major == 3:
        terms = v3._approval_grant_payload(value, bounds)
    else:
        _fail()
    return payload, terms


def _one(terms: GrantDecoded) -> tuple[str, tuple[Tagged, ...]]:
    _require(len(terms.operations) == 1)
    operation = terms.operations[0].v
    selectors = _array(operation["selectors"])
    kinds = tuple(_string(sel.v.get("kind")) for sel in selectors if isinstance(sel, JObject))
    _require(
        kinds == ("all",)
        or ("equals" in kinds and all(kind in ("equals", "lte", "gte") for kind in kinds))
    )
    return _string(operation["name"]), selectors


def _covered(obj: JObject, parent: tuple[str, ...], paths: set[tuple[str, ...]]) -> bool:
    for name, value in obj.v.items():
        path = (*parent, name)
        if path in paths:
            continue
        if not isinstance(value, JObject) or not value.v or not _covered(value, path, paths):
            return False
    return True


def _invocation(payload: bytes, operation: str, arguments: Tagged, bounds: Bounds) -> bytes:
    _, terms = _payload(_canonical(payload, bounds), bounds)
    name, selectors = _one(terms)
    if name != operation or not isinstance(arguments, JObject):
        _fail()
    raw_digest = _unwrap(_REQUEST_DIGESTS[terms.version](operation, arguments, bounds))
    paths: set[tuple[str, ...]] = set()
    only_all = False
    selector: Selector | v2.V2Selector | v3.V3Selector
    for entry in selectors:
        if terms.version == 1:
            selector = _unwrap(parse_selector(entry, bounds))
            _require(_unwrap(selector_matches(selector, arguments)))
        elif terms.version == 2:
            selector = _unwrap(v2.parse_selector(entry, bounds))
            _require(_unwrap(v2.selector_matches(selector, arguments)))
        else:
            selector = _unwrap(v3.parse_selector(entry, bounds))
            _require(_unwrap(v3.selector_matches(selector, arguments)))
        if isinstance(selector, SelEquals):
            paths.add(selector.path)
        elif isinstance(selector, SelAll):
            only_all = len(selectors) == 1
    _require(_covered(arguments, (), paths) if arguments.v else only_all)
    return raw_digest


def grant_payload(
    grant: v1.GrantProducer | v2.GrantProducer | v3.GrantProducer, bounds: Bounds | None = None
) -> Result[bytes]:
    """Return the major's exact canonical grant payload bytes."""

    def body() -> bytes:
        b = _bounds(bounds)
        if isinstance(grant, v1.GrantProducer):
            signing = _unwrap(v1.grant_signing_input(grant, b))
        elif isinstance(grant, v2.GrantProducer):
            signing = _unwrap(v2.grant_signing_input(grant, b))
        elif isinstance(grant, v3.GrantProducer):
            signing = _unwrap(v3.grant_signing_input(grant, b))
        else:
            _fail()
        value = _unwrap(
            base64url_decode(signing.payload_segment, _limit(b, "decoded_segment_bytes"))
        )
        return _payload(_canonical(value, b), b)[0]

    return _trying(body)


def invocation_digest(
    payload: bytes, operation: str, arguments: Tagged, bounds: Bounds | None = None
) -> Result[bytes]:
    """Return a request digest after the one-operation coverage check."""
    return _trying(lambda: _invocation(payload, operation, arguments, _bounds(bounds)))


def _cap(value: Tagged, bounds: Bounds) -> Cap | None:
    if isinstance(value, JNull):
        return None
    fields = _object(
        value,
        "window_seconds max_count sum_path max_sum distinct_path max_distinct release_on_final_result",
    )
    window = _num(fields["window_seconds"])
    _require(window >= 1)
    maxima: list[int | None] = []
    for name, minimum in (("max_count", 1), ("max_sum", 0), ("max_distinct", 1)):
        member = fields[name]
        maximum = None if isinstance(member, JNull) else _num(member)
        _require(maximum is None or maximum >= minimum)
        maxima.append(maximum)
    count, total, distinct = maxima
    _require(any(maximum is not None for maximum in maxima))
    paths: list[tuple[str, ...] | None] = []
    for name, maximum in (("sum_path", total), ("distinct_path", distinct)):
        path = fields[name]
        _require(isinstance(path, JNull) == (maximum is None))
        paths.append(None if isinstance(path, JNull) else _parse_path(path, bounds))
    release = fields["release_on_final_result"]
    if not isinstance(release, JBool):
        _fail()
    return Cap(window, count, paths[0], total, paths[1], distinct, release.v)


def _decode(document: bytes, bounds: Bounds) -> tuple[Document, GrantDecoded]:
    return _document(_object(_canonical(document, bounds), _DOCUMENT_MEMBERS), 1, bounds)


def _document(
    fields: dict[str, Tagged], version: int, bounds: Bounds
) -> tuple[Document, GrantDecoded]:
    """Check the members both revisions share. The caller's function selects the version."""
    _require(_num(fields["v"]) == version and _string(fields["profile"]) == _DOCUMENT)
    context = _object(fields["context"], "domain environment realm application")
    binding = Context(
        *(
            _identifier(_string(context[key]), bounds)
            for key in ("domain", "environment", "realm", "application")
        )
    )
    applicant = _identifier(_string(fields["requester"]), bounds)
    requested_by = fields["initiator"]
    initiator = (
        None if isinstance(requested_by, JNull) else _identifier(_string(requested_by), bounds)
    )
    basis = fields["basis"]
    if not isinstance(basis, JObject):
        _fail()
    kind = _string(basis.v.get("kind"))
    _require(kind in ("parent_grant", "authority_profile"))
    member = "id" if kind == "parent_grant" else "path"
    basis_id = _identifier(_string(_object(basis, f"kind {member}")[member]), bounds)
    revision = _identifier(_string(fields["profile_revision"]), bounds)
    grant = fields["grant"]
    if not isinstance(grant, JObject):
        _fail()
    payload, terms = _payload(grant, bounds)
    effects: list[tuple[str, bytes | None]] = []
    entries = _array(fields["effects"])
    _require(len(entries) == len(terms.operations))
    for operation, entry in zip(terms.operations, entries, strict=True):
        if not isinstance(entry, JObject):
            _fail()
        name = _string(operation.v.get("name"))
        _require(_string(entry.v.get("operation")) == name)
        match _string(entry.v.get("kind")):
            case "absent":
                _object(entry, "operation kind")
                effects.append((name, None))
            case "statement":
                effects.append((name, _unhash(_object(entry, "operation kind digest")["digest"])))
            case _:
                _fail()
    expiry = _num(fields["expires_at"])
    form = fields["form"]
    if not isinstance(form, JObject):
        _fail()
    kind = _string(form.v.get("kind"))
    body: bytes | Cap | None
    if kind == "one_operation":
        _one(terms)
        _require(terms.expires_at <= expiry)
        body = _unhash(_object(form, "kind invocation")["invocation"])
    elif kind == "standing":
        body = _cap(_object(form, "kind cap")["cap"], bounds)
    else:
        _fail()
    return Document(
        binding,
        applicant,
        initiator,
        (_string(basis.v.get("kind")), basis_id),
        revision,
        payload,
        tuple(effects),
        (kind, body),
        expiry,
    ), terms


def decode(document: bytes, bounds: Bounds | None = None) -> Result[Document]:
    """Decode a canonical approval document."""
    return _trying(lambda: _decode(document, _bounds(bounds))[0])


def decode_grant(document: bytes, bounds: Bounds | None = None) -> Result[GrantTerms]:
    """Decode the proposed grant's terms."""
    return _trying(lambda: _terms(_decode(document, _bounds(bounds))[1]))


def _terms(g: GrantDecoded) -> GrantTerms:
    return GrantTerms(
        g.version,
        g.issuer,
        g.grant_id,
        g.audiences,
        g.issued_at,
        g.not_before,
        g.expires_at,
        g.holder_thumbprint,
        g.operations,
    )


def digest(document: bytes, bounds: Bounds | None = None) -> Result[bytes]:
    """Hash the exact bytes of a validated approval document."""

    def body() -> bytes:
        _decode(document, _bounds(bounds))
        return sha256(_DOCUMENT_DOMAIN + document).digest()

    return _trying(body)


def _challenge(value: Challenge, bounds: Bounds) -> bytes:
    if type(value) is not Challenge:
        _fail()
    action = _tag(value.action)
    _require(value.action in ("approve", "refuse"))
    revision = _int(value.revision, bounds)
    _require(revision >= 1)
    tags: dict[str, Tagged] = {
        "action": action,
        "revision": JInt(revision),
        "digest": JString(_b64(_digest(value.document_digest))),
        "nonce": JString(_b64(_digest(value.nonce))),
    }
    for label, member in (("case_id", value.case_id), ("slot", value.slot), ("role", value.role)):
        tags[label] = _tag(_identifier(member, bounds))
    encoded = _unwrap(jcs_encode(JObject(tags), bounds))
    _require(len(encoded) <= _limit(bounds, "json_bytes"))
    return sha256(_CHALLENGE_DOMAIN + encoded).digest()


def challenge(value: Challenge, bounds: Bounds | None = None) -> Result[bytes]:
    """Produce the raw WebAuthn challenge."""
    return _trying(lambda: _challenge(value, _bounds(bounds)))


def _answer(answer: bytes, bounds: Bounds) -> Answer:
    fields = _object(
        _canonical(answer, bounds),
        "v profile nonce credential_id authenticator_data client_data_json signature",
    )
    _require(_num(fields["v"]) == 1 and _string(fields["profile"]) == _ANSWER)
    return Answer(
        _unhash(fields["nonce"]),
        _bytes(fields["credential_id"], 1, 1023),
        _bytes(fields["authenticator_data"], 37, 6144),
        _bytes(fields["client_data_json"], 1, 6144),
        _bytes(fields["signature"], 1, 512),
    )


def decode_answer(answer: bytes, bounds: Bounds | None = None) -> Result[Answer]:
    """Decode the original assertion values without verifying them."""
    return _trying(lambda: _answer(answer, _bounds(bounds)))


def encode_answer(answer: Answer, bounds: Bounds | None = None) -> Result[bytes]:
    """Encode an answer and preserve the original authenticator and client data bytes."""

    def body() -> bytes:
        if type(answer) is not Answer:
            _fail()
        b = _bounds(bounds)
        tags: dict[str, Tagged] = {"v": JInt(1), "profile": _tag(_ANSWER)}
        for name, value, minimum, maximum in (
            ("nonce", answer.nonce, 32, 32),
            ("credential_id", answer.credential_id, 1, 1023),
            ("authenticator_data", answer.authenticator_data, 37, 6144),
            ("client_data_json", answer.client_data_json, 1, 6144),
            ("signature", answer.signature, 1, 512),
        ):
            _require(type(value) is bytes and minimum <= len(value) <= maximum)
            tags[name] = JString(_b64(value))
        encoded = _unwrap(jcs_encode(JObject(tags), b))
        _answer(encoded, b)
        return encoded

    return _trying(body)


def _der_integer(data: bytes) -> tuple[int, bytes]:
    """Read one minimal non-negative DER INTEGER of at most 33 content bytes."""
    _require(len(data) >= 3 and data[0] == 0x02 and 1 <= data[1] <= 33)
    value, rest = data[2 : 2 + data[1]], data[2 + data[1] :]
    _require(len(value) == data[1] and value[0] < 0x80)
    _require(len(value) == 1 or value[0] != 0 or value[1] >= 0x80)
    return int.from_bytes(value, "big"), rest


def _raw_signature(signature: bytes) -> bytes:
    """Convert a strict DER ECDSA signature to its raw low-S form."""
    _require(len(signature) >= 2 and signature[0] == 0x30 and signature[1] == len(signature) - 2)
    r, rest = _der_integer(signature[2:])
    s, rest = _der_integer(rest)
    _require(not rest and 0 < r < v3.P256_N and 0 < s < v3.P256_N)
    return r.to_bytes(32, "big") + min(s, v3.P256_N - s).to_bytes(32, "big")


def _rs256_verify(key: RS256Key, message: bytes, signature: bytes) -> bool:
    value = key.modulus
    _require(type(value) is bytes and 256 <= len(value) <= 512 and value[0] != 0)
    modulus = int.from_bytes(value, "big")
    _require(type(key.exponent) is int and key.exponent == 65537)
    _require(2048 <= modulus.bit_length() <= 4096 and modulus & 1 and len(signature) == len(value))
    public = rsa.RSAPublicNumbers(key.exponent, modulus).public_key()
    try:
        public.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def _signature(key: ES256Key | RS256Key, message: bytes, signature: bytes) -> None:
    if type(key) is ES256Key:
        _require(type(key.point) is bytes)
        raw = _raw_signature(signature)
        point = v3._validated_public_key(key.point)
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        _require(v3._es256_verify(message, raw, public))
    elif type(key) is RS256Key:
        _require(_rs256_verify(key, message, signature))
    else:
        _fail()


def _verify(document: bytes, answer: bytes, expected: ExpectedAnswer) -> AnswerFacts:
    if type(expected) is not ExpectedAnswer:
        _fail()
    b = _bounds(expected.bounds)
    return _verify_decoded(document, _decode(document, b), answer, expected, b)


def _verify_decoded(
    document: bytes,
    decoded: tuple[Document, GrantDecoded],
    answer: bytes,
    expected: ExpectedAnswer,
    b: Bounds,
) -> AnswerFacts:
    """Authenticate an answer over the exact bytes of an already decoded document."""
    if type(expected.credential) is not Credential:
        _fail()
    key = expected.credential
    doc, grant = decoded
    client = _answer(answer, b)
    _require(type(expected.context) is Context and doc.context == expected.context)
    now = _int(expected.time, b)
    _require(now < doc.expires_at and _int(key.valid_from, b) <= now)
    _require(key.valid_before is None or now < _int(key.valid_before, b))
    _require(type(key.credential_id) is bytes and key.credential_id == client.credential_id)
    _require(_identifier(expected.person, b) == key.person)
    _require(expected.separation in ("required", "not_required"))
    if expected.separation == "required":
        _require(
            doc.initiator is not None and expected.person not in (doc.requester, doc.initiator)
        )
    _require(client.nonce == expected.nonce)
    document_hash = sha256(_DOCUMENT_DOMAIN + document).digest()
    ceremony = Challenge(
        document_hash,
        expected.case_id,
        expected.revision,
        expected.slot,
        expected.role,
        expected.action,
        expected.nonce,
    )
    token = _challenge(ceremony, b)
    client_data = _unwrap(json_decode(client.client_data_json, b))
    if not isinstance(client_data, JObject):
        _fail()
    fields = client_data.v
    _require(fields.get("type") == _tag("webauthn.get"))
    _require(fields.get("challenge") == JString(_b64(token)))
    _require(fields.get("origin") == _tag(_identifier(expected.origin, b)))
    _require("topOrigin" not in fields and fields.get("crossOrigin", JBool(False)) == JBool(False))
    data = client.authenticator_data
    _require(data[:32] == sha256(_identifier(expected.rp_id, b).encode()).digest())
    flags = data[32]
    eligible, backed_up = bool(flags & 8), bool(flags & 16)
    _require(flags & 5 == 5 and not (flags & 64) and (eligible or not backed_up))
    _require(bool(flags & 128) == (len(data) > 37))
    _signature(key.public_key, data + sha256(client.client_data_json).digest(), client.signature)
    return AnswerFacts(
        1,
        document_hash,
        expected.context,
        expected.case_id,
        expected.revision,
        expected.slot,
        expected.role,
        expected.action,
        expected.nonce,
        expected.person,
        client.credential_id,
        expected.rp_id,
        expected.origin,
        int.from_bytes(data[33:37], "big"),
        eligible,
        backed_up,
        grant.grant_id,
    )


def verify_answer(document: bytes, answer: bytes, expected: ExpectedAnswer) -> Result[AnswerFacts]:
    """Authenticate the expected choice with the caller's registered passkey."""
    return _trying(lambda: _verify(document, answer, expected))


def grant_signing_input(
    document: bytes, key_id: str, bounds: Bounds | None = None
) -> Result[SigningInput]:
    """Produce an issuer signing input over the unchanged grant payload."""

    def body() -> SigningInput:
        b = _bounds(bounds)
        return _signing_input(*_decode(document, b), key_id, b)

    return _trying(body)


def _signing_input(doc: Document, grant: GrantDecoded, key_id: str, b: Bounds) -> SigningInput:
    _unwrap(str_utf8(key_id))
    _require(1 <= len(key_id) <= _limit(b, "kid_bytes"))
    _require(
        all(
            c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-"
            for c in key_id
        )
    )
    header = JObject(
        {
            "alg": _tag("ES256" if grant.version == 3 else "EdDSA"),
            "kid": _tag(key_id),
            "typ": _tag("ba+cap"),
        }
    )
    protected = _unwrap(jcs_encode(header, b))
    _require(len(protected) <= _limit(b, "decoded_segment_bytes"))
    h, p = _b64(protected), _b64(doc.grant)
    _require(
        len(h) <= _limit(b, "encoded_segment_bytes")
        and len(h) + len(p) + 88 <= _limit(b, "compact_bytes")
    )
    return SigningInput("grant", h, p)


def _nullable_int(value: int | None, bounds: Bounds) -> Tagged:
    return JNull() if value is None else JInt(_int(value, bounds))


def _nullable_path(path: tuple[str, ...] | None) -> Tagged:
    if path is None:
        return JNull()
    _require(type(path) is tuple)
    return JArray(tuple(_tag(item) for item in path))


def _encode_form(form: tuple[str, bytes | Cap | None], bounds: Bounds) -> JObject:
    if type(form) is not tuple or len(form) != 2:
        _fail()
    kind, content = form
    if kind == "one_operation":
        return JObject({"kind": _tag(kind), "invocation": JString(_b64(_digest(content)))})
    _require(kind == "standing")
    cap: Tagged
    if content is None:
        cap = JNull()
    elif type(content) is Cap:
        _require(type(content.release_on_final_result) is bool)
        cap = JObject(
            {
                "window_seconds": JInt(_int(content.window_seconds, bounds)),
                "max_count": _nullable_int(content.max_count, bounds),
                "sum_path": _nullable_path(content.sum_path),
                "max_sum": _nullable_int(content.max_sum, bounds),
                "distinct_path": _nullable_path(content.distinct_path),
                "max_distinct": _nullable_int(content.max_distinct, bounds),
                "release_on_final_result": JBool(content.release_on_final_result),
            }
        )
    else:
        _fail()
    return JObject({"kind": _tag(kind), "cap": cap})


def _effect_entry(entry: tuple[str, bytes | None]) -> JObject:
    if type(entry) is not tuple or len(entry) != 2:
        _fail()
    name, value = entry
    members: dict[str, Tagged] = {
        "operation": _tag(name),
        "kind": _tag("absent" if value is None else "statement"),
    }
    if value is not None:
        members["digest"] = JString(_b64(_digest(value)))
    return JObject(members)


def _wire(document: Document, version: int, extra: dict[str, Tagged], b: Bounds) -> JObject:
    """Build the members both revisions share. The caller's function selects the version."""
    if type(document.context) is not Context:
        _fail()
    grant = _canonical(document.grant, b)
    _, terms = _payload(grant, b)
    _require(type(document.effects) is tuple and len(document.effects) == len(terms.operations))
    _require(type(document.basis) is tuple and len(document.basis) == 2)
    kind, value = document.basis
    _require(kind in ("parent_grant", "authority_profile"))
    context = document.context
    return JObject(
        {
            "v": JInt(version),
            **extra,
            "profile": _tag(_DOCUMENT),
            "context": JObject(
                {
                    "domain": _tag(context.domain),
                    "environment": _tag(context.environment),
                    "realm": _tag(context.realm),
                    "application": _tag(context.application),
                }
            ),
            "requester": _tag(document.requester),
            "initiator": JNull() if document.initiator is None else _tag(document.initiator),
            "basis": JObject(
                {"kind": _tag(kind), "id" if kind == "parent_grant" else "path": _tag(value)}
            ),
            "profile_revision": _tag(document.profile_revision),
            "grant": grant,
            "effects": JArray(tuple(_effect_entry(entry) for entry in document.effects)),
            "form": _encode_form(document.form, b),
            "expires_at": JInt(_int(document.expires_at, b)),
        }
    )


def encode(document: Document, bounds: Bounds | None = None) -> Result[bytes]:
    """Encode the proposed grant and its approval terms as canonical bytes."""

    def body() -> bytes:
        if type(document) is not Document:
            _fail()
        b = _bounds(bounds)
        encoded = _unwrap(jcs_encode(_wire(document, 1, {}, b), b))
        _decode(encoded, b)
        return encoded

    return _trying(body)
