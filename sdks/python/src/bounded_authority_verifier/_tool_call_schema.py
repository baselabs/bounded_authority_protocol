"""Private, pinned MCP tool-call shape validator.

Source: MCP revision 2026-07-28, schema commit
dae694f61a31f7a3ec2af3aff709e11f70f61e48, SHA-256
ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203.
Only the 29 definitions reachable from CallToolRequestParams are implemented.
Inputs are trees produced by the existing bounded decoder, never arbitrary host values.
This is not a schema loader, extension registry, or general JSON Schema evaluator.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import cast

from .error import InvalidError, _fail
from .json_alg import JArray, JBool, JFloat, JInt, JObject, JString, Tagged

_Check = Callable[[Tagged], None]
# BAP restricts prefix labels to ASCII, preserving exact case without normalization.
_PREFIX_LABEL = re.compile(r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?\Z")
_META_NAME = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?)?\Z")


def metadata_prefix(key: str, *, mandatory: bool = False) -> tuple[str, ...]:
    """Check key syntax and return case-folded labels for namespace classification.

    The original metadata key is never rewritten.
    """
    if "/" in key:
        if key.count("/") != 1:
            _fail("tool-call schema: metadata key")
        prefix, name = key.split("/")
        labels = tuple(prefix.split("."))
        if not all(_PREFIX_LABEL.fullmatch(label) for label in labels):
            _fail("tool-call schema: metadata prefix")
    else:
        if mandatory:
            _fail("tool-call schema: required metadata prefix")
        labels, name = (), key
    if _META_NAME.fullmatch(name) is None:
        _fail("tool-call schema: metadata name")
    return tuple(label.lower() for label in labels)


def _object(value: Tagged) -> dict[str, Tagged]:
    if not isinstance(value, JObject):
        _fail("tool-call schema: object")
    return value.v


def _shape(
    value: Tagged,
    required: dict[str, _Check],
    optional: dict[str, _Check] | None = None,
) -> dict[str, Tagged]:
    """Known properties are asserted; unknown properties remain OPEN in this schema."""
    members = _object(value)
    if not required.keys() <= members.keys():
        _fail("tool-call schema: required property")
    for name, check in required.items():
        check(members[name])
    for name, check in (optional or {}).items():
        if name in members:
            check(members[name])
    return members


def _string(value: Tagged) -> None:
    if not isinstance(value, JString):
        _fail("tool-call schema: string")


def _boolean(value: Tagged) -> None:
    if not isinstance(value, JBool):
        _fail("tool-call schema: Boolean")


def _integer(value: Tagged) -> None:
    # JSON Schema integer has zero fractional part; this is not the RPC-ID lexical rule.
    if isinstance(value, JInt) or isinstance(value, JFloat) and value.v.is_integer():
        return
    _fail("tool-call schema: mathematical integer")


def _object_only(value: Tagged) -> None:
    _object(value)


def _enum(value: Tagged, allowed: tuple[bytes, ...]) -> None:
    _string(value)
    if cast(JString, value).v not in allowed:
        _fail("tool-call schema: enum")


def _literal(expected: bytes) -> _Check:
    def check(value: Tagged) -> None:
        _enum(value, (expected,))

    return check


def _array(value: Tagged, item: _Check) -> None:
    if not isinstance(value, JArray):
        _fail("tool-call schema: array")
    for entry in value.v:
        item(entry)


def _items(item: _Check) -> _Check:
    return lambda value: _array(value, item)


def _any_of(value: Tagged, alternatives: tuple[_Check, ...]) -> None:
    # anyOf accepts one OR multiple matching alternatives. Only closed validation failures retry.
    for check in alternatives:
        try:
            check(value)
            return
        except InvalidError:
            pass
    _fail("tool-call schema: anyOf")


def _map(value: Tagged, item: _Check) -> None:
    for entry in _object(value).values():
        item(entry)


# 1: CallToolRequestParams. The binding adds its exact five-member closure.
def validate_params(value: Tagged) -> None:
    _shape(
        value,
        {"_meta": _request_meta_object, "name": _string},
        {"arguments": _object_only, "inputResponses": _input_responses, "requestState": _string},
    )


# 2: RequestMetaObject. Carrier and closed top-level policy belong to the binding.
def _request_meta_object(value: Tagged) -> None:
    _meta_object(value)
    _shape(
        value,
        {
            "io.modelcontextprotocol/clientCapabilities": _client_capabilities,
            "io.modelcontextprotocol/protocolVersion": _string,
        },
        {
            "io.modelcontextprotocol/clientInfo": _implementation,
            "io.modelcontextprotocol/logLevel": _logging_level,
            "progressToken": _progress_token,
        },
    )


# 3: ClientCapabilities. Both named settings and the outer capability object are OPEN.
def _client_capabilities(value: Tagged) -> None:
    _shape(
        value,
        {},
        {
            "elicitation": _elicitation,
            "sampling": _sampling,
            "roots": _object_only,
            "experimental": _json_object_map,
            "extensions": _extensions,
        },
    )


def _elicitation(value: Tagged) -> None:
    _shape(value, {}, {"form": _json_object, "url": _json_object})


def _sampling(value: Tagged) -> None:
    _shape(value, {}, {"context": _json_object, "tools": _json_object})


def _json_object_map(value: Tagged) -> None:
    _map(value, _json_object)


def _extensions(value: Tagged) -> None:
    for key, declaration in _object(value).items():
        metadata_prefix(key, mandatory=True)
        _json_object(declaration)
    # Official reserved-prefix extension keys are allowed here. Transit reservation is different.


# 4: InputResponses; map keys are not metadata keys.
def _input_responses(value: Tagged) -> None:
    _map(value, _input_response)


# 5: InputResponse.
def _input_response(value: Tagged) -> None:
    _any_of(value, (_create_message_result, _list_roots_result, _elicit_result))


# 6: CreateMessageResult.
def _create_message_result(value: Tagged) -> None:
    _shape(
        value,
        {"content": _sampling_result_content, "model": _string, "role": _role},
        {"_meta": _meta_object, "stopReason": _string},
    )


def _sampling_result_content(value: Tagged) -> None:
    if isinstance(value, JArray):
        _array(value, _sampling_message_content_block)
    else:
        _sampling_message_content_block(value)


# 7: ListRootsResult.
def _list_roots_result(value: Tagged) -> None:
    _shape(value, {"roots": _items(_root)})


# 8: ElicitResult. Form/request association is host context, not supplied to this validator.
def _elicit_result(value: Tagged) -> None:
    _shape(value, {"action": _elicit_action}, {"content": _elicit_content})


def _elicit_action(value: Tagged) -> None:
    _enum(value, (b"accept", b"cancel", b"decline"))


def _elicit_content(value: Tagged) -> None:
    _map(value, _elicit_value)


def _elicit_value(value: Tagged) -> None:
    _any_of(value, (_items(_string), _string, _integer, _boolean))


# 9: JSONObject and 10: JSONValue. These names exclude null and fractional numbers.
def _json_object(value: Tagged) -> None:
    _map(value, _json_value)


def _json_value(value: Tagged) -> None:
    _any_of(value, (_json_object, _items(_json_value), _string, _integer, _boolean))


# 11: Implementation.
def _implementation(value: Tagged) -> None:
    _shape(
        value,
        {"name": _string, "version": _string},
        {"description": _string, "title": _string, "icons": _items(_icon), "websiteUrl": _string},
    )


# 12: Icon. The declared dialect treats format as annotation, not assertion.
def _icon(value: Tagged) -> None:
    _shape(
        value,
        {"src": _string},
        {"mimeType": _string, "sizes": _items(_string), "theme": _icon_theme},
    )


def _icon_theme(value: Tagged) -> None:
    _enum(value, (b"dark", b"light"))


# 13: LoggingLevel.
def _logging_level(value: Tagged) -> None:
    _enum(
        value,
        (b"alert", b"critical", b"debug", b"emergency", b"error", b"info", b"notice", b"warning"),
    )


# 14: ProgressToken.
def _progress_token(value: Tagged) -> None:
    _any_of(value, (_string, _integer))


# 15: MetaObject. All values are arbitrary bounded I-JSON; only keys have this local rule.
def _meta_object(value: Tagged) -> None:
    for key in _object(value):
        metadata_prefix(key)


# 16: TextContent.
def _text_content(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"text"), "text": _string},
        {"_meta": _meta_object, "annotations": _annotations},
    )


# 17: ImageContent.
def _image_content(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"image"), "data": _string, "mimeType": _string},
        {"_meta": _meta_object, "annotations": _annotations},
    )


# 18: AudioContent.
def _audio_content(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"audio"), "data": _string, "mimeType": _string},
        {"_meta": _meta_object, "annotations": _annotations},
    )


# 19: ToolUseContent. input is an arbitrary-valued object, not JSONObject.
def _tool_use_content(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"tool_use"), "id": _string, "name": _string, "input": _object_only},
        {"_meta": _meta_object},
    )


# 20: ToolResultContent. structuredContent is unconstrained JSON, including null/fractions.
def _tool_result_content(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"tool_result"), "toolUseId": _string, "content": _items(_content_block)},
        {"_meta": _meta_object, "isError": _boolean},
    )
    # No normalization/default insertion; structuredContent is deliberately not JSONValue.


# 21: SamplingMessageContentBlock.
def _sampling_message_content_block(value: Tagged) -> None:
    _any_of(
        value,
        (_text_content, _image_content, _audio_content, _tool_use_content, _tool_result_content),
    )


# 22: Role.
def _role(value: Tagged) -> None:
    _enum(value, (b"assistant", b"user"))


# 23: Root. The explicit file:// MUST is independent of the format annotation.
def _root(value: Tagged) -> None:
    members = _shape(value, {"uri": _string}, {"_meta": _meta_object, "name": _string})
    if not cast(JString, members["uri"]).v.startswith(b"file://"):
        _fail("tool-call schema: root URI prefix")


# 24: Annotations.
def _annotations(value: Tagged) -> None:
    _shape(value, {}, {"audience": _items(_role), "lastModified": _string, "priority": _priority})


def _priority(value: Tagged) -> None:
    if not isinstance(value, (JInt, JFloat)) or not 0 <= value.v <= 1:
        _fail("tool-call schema: priority")


# 25: ContentBlock. Tool-use/result are not recursive ContentBlock alternatives.
def _content_block(value: Tagged) -> None:
    _any_of(
        value, (_text_content, _image_content, _audio_content, _resource_link, _embedded_resource)
    )


# 26: ResourceLink.
def _resource_link(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"resource_link"), "name": _string, "uri": _string},
        {
            "_meta": _meta_object,
            "annotations": _annotations,
            "description": _string,
            "title": _string,
            "icons": _items(_icon),
            "mimeType": _string,
            "size": _integer,
        },
    )


# 27: EmbeddedResource. An object may match both OPEN text/blob resource alternatives.
def _embedded_resource(value: Tagged) -> None:
    _shape(
        value,
        {"type": _literal(b"resource"), "resource": _resource_contents},
        {"_meta": _meta_object, "annotations": _annotations},
    )


def _resource_contents(value: Tagged) -> None:
    _any_of(value, (_text_resource_contents, _blob_resource_contents))


# 28: TextResourceContents.
def _text_resource_contents(value: Tagged) -> None:
    _shape(value, {"uri": _string, "text": _string}, {"_meta": _meta_object, "mimeType": _string})


# 29: BlobResourceContents.
def _blob_resource_contents(value: Tagged) -> None:
    _shape(value, {"uri": _string, "blob": _string}, {"_meta": _meta_object, "mimeType": _string})
