// Primary MCP schema commit dae694f61a31f7a3ec2af3aff709e11f70f61e48;
// SHA256 ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203.
// Implements all 29 definitions reachable from CallToolRequestParams. Native
// JsonDecode has already bounded and validated the entire input value tree.
// OPEN properties remain intact; these predicates never transform input.
package verifier

import (
	"math"
	"strings"
	"unicode/utf8"
)

type toolSchemaField struct {
	name     string
	required bool
	check    func(Value) bool
}

func toolSchemaObject(value Value, fields ...toolSchemaField) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, field := range fields {
		item, present := toolCallMember(object, field.name)
		if !present {
			if field.required {
				return false
			}
			continue
		}
		if !field.check(item) {
			return false
		}
	}
	// No reachable object is closed by additionalProperties:false in the source.
	return true
}
func toolSchemaArray(value Value, check func(Value) bool) bool {
	array, ok := value.(Arr)
	if !ok {
		return false
	}
	for _, item := range array {
		if !check(item) {
			return false
		}
	}
	return true
}
func toolSchemaString(value Value) bool  { _, ok := value.(Str); return ok }
func toolSchemaBoolean(value Value) bool { _, ok := value.(Bool); return ok }
func toolSchemaAny(value Value) bool {
	switch value.(type) {
	case Null, Bool, Int, Float, Str, Arr, Obj:
		return true
	default:
		return false
	}
}
func toolSchemaArbitraryObject(value Value) bool { _, ok := value.(Obj); return ok }
func toolSchemaInteger(value Value) bool {
	switch v := value.(type) {
	case Int:
		return true
	case Float:
		n := float64(v)
		return !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n
	default:
		return false
	}
}
func toolSchemaScalar(value Value) bool {
	return toolSchemaString(value) || toolSchemaInteger(value) || toolSchemaBoolean(value)
}
func toolSchemaStringArray(value Value) bool { return toolSchemaArray(value, toolSchemaString) }

// #/$defs/CallToolRequestParams. The binding, not this OPEN definition, closes
// the five permitted params names and removes only params._meta.
func toolSchemaCallToolRequestParams(value Value) bool {
	return toolSchemaObject(value,
		toolSchemaField{"_meta", true, toolSchemaRequestMetaObject},
		toolSchemaField{"name", true, toolSchemaString},
		toolSchemaField{"arguments", false, toolSchemaArbitraryObject},
		toolSchemaField{"inputResponses", false, toolSchemaInputResponses},
		toolSchemaField{"requestState", false, toolSchemaString})
}

// #/$defs/RequestMetaObject. Its description inherits MetaObject key rules.
func toolSchemaRequestMetaObject(value Value) bool {
	return toolSchemaMetaObject(value) && toolSchemaObject(value,
		toolSchemaField{toolCallCapabilitiesKey, true, toolSchemaClientCapabilities},
		toolSchemaField{toolCallRevisionKey, true, toolSchemaString},
		toolSchemaField{toolCallClientInfoKey, false, toolSchemaImplementation},
		toolSchemaField{toolCallLoggingKey, false, toolSchemaLoggingLevel},
		toolSchemaField{"progressToken", false, toolSchemaProgressToken})
}

// #/$defs/ClientCapabilities is explicitly OPEN. Only experimental/extensions
// are maps to JSONObject; arbitrary additional capability values are not.
func toolSchemaClientCapabilities(value Value) bool {
	return toolSchemaObject(value,
		toolSchemaField{"elicitation", false, toolSchemaElicitationCapabilities},
		toolSchemaField{"sampling", false, toolSchemaSamplingCapabilities},
		toolSchemaField{"roots", false, toolSchemaArbitraryObject},
		toolSchemaField{"experimental", false, toolSchemaJSONObjectMap},
		toolSchemaField{"extensions", false, toolSchemaExtensionMap})
}
func toolSchemaElicitationCapabilities(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"form", false, toolSchemaJSONObject}, toolSchemaField{"url", false, toolSchemaJSONObject})
}
func toolSchemaSamplingCapabilities(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"context", false, toolSchemaJSONObject}, toolSchemaField{"tools", false, toolSchemaJSONObject})
}
func toolSchemaJSONObjectMap(value Value) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, member := range object {
		if !toolSchemaJSONObject(member.Val) {
			return false
		}
	}
	return true
}
func toolSchemaExtensionMap(value Value) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, member := range object {
		if !toolSchemaMetadataKey(member.Key, true) || !toolSchemaJSONObject(member.Val) {
			return false
		}
	}
	return true
}

// #/$defs/InputResponses is a map, with unrestricted map-key spelling.
func toolSchemaInputResponses(value Value) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, member := range object {
		if !toolSchemaInputResponse(member.Val) {
			return false
		}
	}
	return true
}

// #/$defs/InputResponse uses anyOf, never oneOf or a first-key discriminator.
func toolSchemaInputResponse(value Value) bool {
	return toolSchemaCreateMessageResult(value) || toolSchemaListRootsResult(value) || toolSchemaElicitResult(value)
}

// #/$defs/CreateMessageResult.
func toolSchemaCreateMessageResult(value Value) bool {
	return toolSchemaObject(value,
		toolSchemaField{"role", true, toolSchemaRole}, toolSchemaField{"model", true, toolSchemaString},
		toolSchemaField{"content", true, toolSchemaSamplingContent}, toolSchemaField{"_meta", false, toolSchemaMetaObject},
		toolSchemaField{"stopReason", false, toolSchemaString})
}
func toolSchemaSamplingContent(value Value) bool {
	return toolSchemaSamplingMessageContentBlock(value) || toolSchemaArray(value, toolSchemaSamplingMessageContentBlock)
}

// #/$defs/ListRootsResult.
func toolSchemaListRootsResult(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"roots", true, toolSchemaRoots})
}
func toolSchemaRoots(value Value) bool { return toolSchemaArray(value, toolSchemaRoot) }

// #/$defs/ElicitResult. Prior form mode/schema and round association are not
// inputs to this pure constructor. The schema has no conditional assertion.
func toolSchemaElicitResult(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"action", true, toolSchemaElicitAction}, toolSchemaField{"content", false, toolSchemaElicitContent})
}
func toolSchemaElicitAction(value Value) bool {
	return value == Str("accept") || value == Str("cancel") || value == Str("decline")
}
func toolSchemaElicitContent(value Value) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, member := range object {
		if !toolSchemaScalar(member.Val) && !toolSchemaStringArray(member.Val) {
			return false
		}
	}
	return true
}

// #/$defs/JSONObject and #/$defs/JSONValue. The latter's name does not mean
// arbitrary JSON: fractional values/null are excluded recursively by its union.
func toolSchemaJSONObject(value Value) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, member := range object {
		if !toolSchemaJSONValue(member.Val) {
			return false
		}
	}
	return true
}
func toolSchemaJSONValue(value Value) bool {
	return toolSchemaScalar(value) || toolSchemaJSONObject(value) || toolSchemaArray(value, toolSchemaJSONValue)
}

// #/$defs/Implementation includes data properties literally named description
// and title. They are checked strings, distinct from schema documentation.
func toolSchemaImplementation(value Value) bool {
	return toolSchemaObject(value,
		toolSchemaField{"name", true, toolSchemaString}, toolSchemaField{"version", true, toolSchemaString},
		toolSchemaField{"description", false, toolSchemaString}, toolSchemaField{"title", false, toolSchemaString},
		toolSchemaField{"icons", false, toolSchemaIcons}, toolSchemaField{"websiteUrl", false, toolSchemaString})
}
func toolSchemaIcons(value Value) bool { return toolSchemaArray(value, toolSchemaIcon) }

// #/$defs/Icon. URI/byte formats are annotations in the pinned 2020-12 dialect;
// sizes has no asserted WxH pattern and no minItems/nonempty requirement.
func toolSchemaIcon(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"src", true, toolSchemaString},
		toolSchemaField{"mimeType", false, toolSchemaString}, toolSchemaField{"sizes", false, toolSchemaStringArray},
		toolSchemaField{"theme", false, toolSchemaTheme})
}
func toolSchemaTheme(value Value) bool { return value == Str("dark") || value == Str("light") }

// #/$defs/LoggingLevel and #/$defs/ProgressToken. Integer is mathematical,
// unlike the binding's lexical Int-only RPC id rule.
func toolSchemaLoggingLevel(value Value) bool {
	text, ok := value.(Str)
	if !ok {
		return false
	}
	switch text {
	case "alert", "critical", "debug", "emergency", "error", "info", "notice", "warning":
		return true
	default:
		return false
	}
}
func toolSchemaProgressToken(value Value) bool {
	return toolSchemaString(value) || toolSchemaInteger(value)
}

// #/$defs/MetaObject. Its values remain arbitrary bounded I-JSON.
func toolSchemaMetaObject(value Value) bool {
	object, ok := value.(Obj)
	if !ok {
		return false
	}
	for _, member := range object {
		if !toolSchemaMetadataKey(member.Key, false) {
			return false
		}
	}
	return true
}

// #/$defs/TextContent.
func toolSchemaTextContent(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaTextTag}, toolSchemaField{"text", true, toolSchemaString},
		toolSchemaField{"_meta", false, toolSchemaMetaObject}, toolSchemaField{"annotations", false, toolSchemaAnnotations})
}
func toolSchemaTextTag(value Value) bool { return value == Str("text") }

// #/$defs/ImageContent and #/$defs/AudioContent keep distinct const values.
func toolSchemaImageContent(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaImageTag}, toolSchemaField{"data", true, toolSchemaString},
		toolSchemaField{"mimeType", true, toolSchemaString}, toolSchemaField{"_meta", false, toolSchemaMetaObject}, toolSchemaField{"annotations", false, toolSchemaAnnotations})
}
func toolSchemaImageTag(value Value) bool { return value == Str("image") }
func toolSchemaAudioContent(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaAudioTag}, toolSchemaField{"data", true, toolSchemaString},
		toolSchemaField{"mimeType", true, toolSchemaString}, toolSchemaField{"_meta", false, toolSchemaMetaObject}, toolSchemaField{"annotations", false, toolSchemaAnnotations})
}
func toolSchemaAudioTag(value Value) bool { return value == Str("audio") }

// #/$defs/ToolUseContent input is an arbitrary object, not JSONObject.
func toolSchemaToolUseContent(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaToolUseTag}, toolSchemaField{"id", true, toolSchemaString},
		toolSchemaField{"name", true, toolSchemaString}, toolSchemaField{"input", true, toolSchemaArbitraryObject}, toolSchemaField{"_meta", false, toolSchemaMetaObject})
}
func toolSchemaToolUseTag(value Value) bool { return value == Str("tool_use") }

// #/$defs/ToolResultContent structuredContent is unconstrained JSON. isError is
// optional and is never injected/defaulted into the artifact by this validator.
func toolSchemaToolResultContent(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaToolResultTag}, toolSchemaField{"toolUseId", true, toolSchemaString},
		toolSchemaField{"content", true, toolSchemaResultContents}, toolSchemaField{"isError", false, toolSchemaBoolean},
		toolSchemaField{"structuredContent", false, toolSchemaAny}, toolSchemaField{"_meta", false, toolSchemaMetaObject})
}
func toolSchemaToolResultTag(value Value) bool { return value == Str("tool_result") }
func toolSchemaResultContents(value Value) bool {
	return toolSchemaArray(value, toolSchemaContentBlock)
}

// #/$defs/SamplingMessageContentBlock.
func toolSchemaSamplingMessageContentBlock(value Value) bool {
	return toolSchemaTextContent(value) || toolSchemaImageContent(value) || toolSchemaAudioContent(value) || toolSchemaToolUseContent(value) || toolSchemaToolResultContent(value)
}

// #/$defs/Role.
func toolSchemaRole(value Value) bool { return value == Str("assistant") || value == Str("user") }

// #/$defs/Root has an explicit file:// prose requirement, independently of the
// generic URI format annotation. No URI normalization or filesystem lookup.
func toolSchemaRoot(value Value) bool {
	if !toolSchemaObject(value, toolSchemaField{"uri", true, toolSchemaString}, toolSchemaField{"name", false, toolSchemaString}, toolSchemaField{"_meta", false, toolSchemaMetaObject}) {
		return false
	}
	object := value.(Obj)
	uri, _ := toolCallMember(object, "uri")
	return strings.HasPrefix(string(uri.(Str)), "file://")
}

// #/$defs/Annotations.
func toolSchemaAnnotations(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"audience", false, toolSchemaAudience}, toolSchemaField{"lastModified", false, toolSchemaString}, toolSchemaField{"priority", false, toolSchemaPriority})
}
func toolSchemaAudience(value Value) bool { return toolSchemaArray(value, toolSchemaRole) }
func toolSchemaPriority(value Value) bool {
	var n float64
	switch v := value.(type) {
	case Int:
		n = float64(v)
	case Float:
		n = float64(v)
	default:
		return false
	}
	return !math.IsNaN(n) && !math.IsInf(n, 0) && n >= 0 && n <= 1
}

// #/$defs/ContentBlock does not include tool_use or tool_result.
func toolSchemaContentBlock(value Value) bool {
	return toolSchemaTextContent(value) || toolSchemaImageContent(value) || toolSchemaAudioContent(value) || toolSchemaResourceLink(value) || toolSchemaEmbeddedResource(value)
}

// #/$defs/ResourceLink size has no minimum; an integral negative is permitted.
func toolSchemaResourceLink(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaResourceLinkTag}, toolSchemaField{"name", true, toolSchemaString},
		toolSchemaField{"uri", true, toolSchemaString}, toolSchemaField{"description", false, toolSchemaString}, toolSchemaField{"title", false, toolSchemaString},
		toolSchemaField{"icons", false, toolSchemaIcons}, toolSchemaField{"mimeType", false, toolSchemaString}, toolSchemaField{"size", false, toolSchemaInteger},
		toolSchemaField{"_meta", false, toolSchemaMetaObject}, toolSchemaField{"annotations", false, toolSchemaAnnotations})
}
func toolSchemaResourceLinkTag(value Value) bool { return value == Str("resource_link") }

// #/$defs/EmbeddedResource uses anyOf: a text+blob object can match both.
func toolSchemaEmbeddedResource(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"type", true, toolSchemaResourceTag}, toolSchemaField{"resource", true, toolSchemaResourceContents},
		toolSchemaField{"_meta", false, toolSchemaMetaObject}, toolSchemaField{"annotations", false, toolSchemaAnnotations})
}
func toolSchemaResourceTag(value Value) bool { return value == Str("resource") }
func toolSchemaResourceContents(value Value) bool {
	return toolSchemaTextResourceContents(value) || toolSchemaBlobResourceContents(value)
}

// #/$defs/TextResourceContents and #/$defs/BlobResourceContents.
func toolSchemaTextResourceContents(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"uri", true, toolSchemaString}, toolSchemaField{"text", true, toolSchemaString},
		toolSchemaField{"mimeType", false, toolSchemaString}, toolSchemaField{"_meta", false, toolSchemaMetaObject})
}
func toolSchemaBlobResourceContents(value Value) bool {
	return toolSchemaObject(value, toolSchemaField{"uri", true, toolSchemaString}, toolSchemaField{"blob", true, toolSchemaString},
		toolSchemaField{"mimeType", false, toolSchemaString}, toolSchemaField{"_meta", false, toolSchemaMetaObject})
}

// Local normative mapping for this immutable binding: prefix letters/digits
// are ASCII, matching the explicit name alphabet. Labels and names retain exact
// bytes; there is no Unicode category lookup, case folding, or normalization.
func toolSchemaMetadataKey(key string, requirePrefix bool) bool {
	if !utf8.ValidString(key) {
		return false
	}
	prefix, name, hasPrefix := strings.Cut(key, "/")
	if !hasPrefix {
		if requirePrefix {
			return false
		}
		name = key
	} else {
		if prefix == "" || strings.Contains(name, "/") {
			return false
		}
		for _, label := range strings.Split(prefix, ".") {
			if len(label) == 0 || !toolSchemaASCIILetter(label[0]) || !toolSchemaASCIIAlphanumeric(label[len(label)-1]) {
				return false
			}
			for i := 0; i < len(label); i++ {
				c := label[i]
				if !toolSchemaASCIIAlphanumeric(c) && c != '-' {
					return false
				}
			}
		}
	}
	if name == "" {
		return true
	}
	if !toolSchemaASCIIAlphanumeric(name[0]) || !toolSchemaASCIIAlphanumeric(name[len(name)-1]) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !toolSchemaASCIIAlphanumeric(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}
func toolSchemaASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func toolSchemaASCIIAlphanumeric(c byte) bool {
	return toolSchemaASCIILetter(c) || c >= '0' && c <= '9'
}
func toolSchemaReservedTransitKey(key string) bool {
	prefix, _, present := strings.Cut(key, "/")
	if !present {
		return false
	}
	// Reservation follows case-insensitive DNS labels; accepted bytes stay exact.
	if strings.EqualFold(prefix, "io.bounded-authority") {
		return true
	}
	labels := strings.Split(prefix, ".")
	return len(labels) > 1 && (strings.EqualFold(labels[1], "mcp") || strings.EqualFold(labels[1], "modelcontextprotocol"))
}
