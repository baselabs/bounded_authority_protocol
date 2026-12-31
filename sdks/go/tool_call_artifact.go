package verifier

import "unicode/utf8"

const (
	toolCallArtifactFormat   = "io.bounded-authority/mcp-tool-call"
	toolCallProtocolRevision = "2026-07-28"
	toolCallCredentialKey    = "io.bounded-authority/capability-authorization"
	toolCallRevisionKey      = "io.modelcontextprotocol/protocolVersion"
	toolCallCapabilitiesKey  = "io.modelcontextprotocol/clientCapabilities"
	toolCallClientInfoKey    = "io.modelcontextprotocol/clientInfo"
	toolCallLoggingKey       = "io.modelcontextprotocol/logLevel"
)

// ToolCallContext is the host-configured binding. It contains no trusted keys,
// parser selected by the presenter, protocol negotiation, or verification bypass.
type ToolCallContext struct {
	ArtifactFormat       string
	Operation            string
	RequiredCapabilities [][]string
	TransitMetadataKeys  []string
}

// PreparedToolCall is preparation output, never verified facts or authority.
// DispatchParameters and CastArguments come from decoding Artifact, after its
// top-level metadata has been removed. Credentials retain the exact raw strings.
type PreparedToolCall struct {
	Artifact           []byte
	ArtifactDigest     [32]byte
	ArtifactFormat     string
	Operation          string
	CastArguments      Value
	Credentials        Credentials
	DispatchParameters Value
	Verification       DecodeStatus
}

// String returns the fixed redacted diagnostic for PreparedToolCall.
func (PreparedToolCall) String() string { return "PreparedToolCall{verification:not_evaluated}" }

// GoString returns the fixed redacted diagnostic for PreparedToolCall.
func (p PreparedToolCall) GoString() string { return p.String() }

// MarshalJSON refuses a generic JSON rendering of credentials and tool input.
func (PreparedToolCall) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// PrepareToolCall prepares one bounded request without verifying credentials,
// selecting trust, dispatching a handler, or accessing a transport. All failures
// return an empty output and the existing value-free ErrInvalid.
func PrepareToolCall(raw []byte, ctx ToolCallContext, bounds *Bounds) (prepared PreparedToolCall, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || !toolCallValidContext(ctx, b) {
		return PreparedToolCall{}, ErrInvalid
	}
	frame, err := JsonDecode(raw, &b)
	if err != nil {
		return PreparedToolCall{}, ErrInvalid
	}
	// The entire original tree is scanned first, including excluded metadata and
	// every member name. No JCS or hash call precedes this binding-local I-JSON gate.
	if !toolCallIJSON(frame) {
		return PreparedToolCall{}, ErrInvalid
	}
	request, ok := frame.(Obj)
	if !ok || !toolCallClosedObject(request, []string{"jsonrpc", "id", "method", "params"}, nil) {
		return PreparedToolCall{}, ErrInvalid
	}
	revision, _ := toolCallMember(request, "jsonrpc")
	method, _ := toolCallMember(request, "method")
	id, _ := toolCallMember(request, "id")
	if revision != Str("2.0") || method != Str("tools/call") || !toolCallRPCID(id) {
		return PreparedToolCall{}, ErrInvalid
	}
	value, _ := toolCallMember(request, "params")
	params, ok := value.(Obj)
	if !ok || !toolCallClosedObject(params, []string{"_meta", "name"}, []string{"arguments", "inputResponses", "requestState"}) || !toolSchemaCallToolRequestParams(params) {
		return PreparedToolCall{}, ErrInvalid
	}
	name, _ := toolCallMember(params, "name")
	if name != Str(ctx.Operation) {
		return PreparedToolCall{}, ErrInvalid
	}
	value, _ = toolCallMember(params, "_meta")
	meta, ok := value.(Obj)
	if !ok {
		return PreparedToolCall{}, ErrInvalid
	}
	credentials, err := toolCallMetadata(meta, ctx, b)
	if err != nil {
		return PreparedToolCall{}, ErrInvalid
	}

	dispatch := make(Obj, 0, len(params)-1)
	for _, member := range params {
		if member.Key != "_meta" {
			dispatch = append(dispatch, member)
		}
	}
	artifact, err := JcsEncode(dispatch, &b)
	if err != nil || len(artifact) > b.ArtifactBytes {
		return PreparedToolCall{}, ErrInvalid
	}
	// Reuse the native decoder and the same resolved bounds. Numeric tags retained
	// from the original request would disagree with JCS's integral-float spelling.
	canonical, err := JsonDecode(artifact, &b)
	if err != nil {
		return PreparedToolCall{}, ErrInvalid
	}
	canonicalParams, ok := canonical.(Obj)
	if !ok {
		return PreparedToolCall{}, ErrInvalid
	}
	arguments, present := toolCallMember(canonicalParams, "arguments")
	if !present {
		arguments = Obj{}
	}
	if _, ok := arguments.(Obj); !ok {
		return PreparedToolCall{}, ErrInvalid
	}
	// Validate the real tagged request projection before artifact hashing. This
	// owner performs its bounded raw-tree walk before allocating the typed tree.
	// No request digest is computed: preparation has no request-hash output.
	if _, err = canonicalRequestBytes(ctx.Operation, arguments, b); err != nil {
		return PreparedToolCall{}, ErrInvalid
	}
	digest, err := ArtifactDigest(artifact, &b)
	if err != nil {
		return PreparedToolCall{}, ErrInvalid
	}
	return PreparedToolCall{Artifact: artifact, ArtifactDigest: digest,
		ArtifactFormat: ctx.ArtifactFormat, Operation: ctx.Operation, CastArguments: arguments,
		Credentials: credentials, DispatchParameters: canonicalParams,
		Verification: DecodeVerificationNotEvaluated}, nil
}

func toolCallRPCID(value Value) bool {
	switch value.(type) {
	case Str, Int:
		return true
	default:
		return false
	}
}

func toolCallValidContext(ctx ToolCallContext, b Bounds) bool {
	if ctx.ArtifactFormat != toolCallArtifactFormat ||
		!validOperationName(ctx.ArtifactFormat, b.OperationBytes) || !validOperationName(ctx.Operation, b.OperationBytes) ||
		len(ctx.RequiredCapabilities) > b.ArrayItems || len(ctx.TransitMetadataKeys) > 16 || len(ctx.TransitMetadataKeys) > b.ArrayItems {
		return false
	}
	for _, path := range ctx.RequiredCapabilities {
		if len(path) == 0 || len(path) > b.PathSegments {
			return false
		}
		for _, key := range path {
			if len(key) > b.KeyBytes || !utf8.ValidString(key) {
				return false
			}
		}
	}
	for _, key := range ctx.TransitMetadataKeys {
		if len(key) > b.KeyBytes || !toolSchemaMetadataKey(key, false) || toolCallFixedMetadataKey(key) ||
			toolCallForbiddenOverrideKey(key) || toolSchemaReservedTransitKey(key) {
			return false
		}
	}
	return true
}

func toolCallMetadata(meta Obj, ctx ToolCallContext, b Bounds) (Credentials, error) {
	// RequestMetaObject remains OPEN in its schema owner. This binding separately
	// owns the closed top-level policy and the exact non-negotiated revision.
	if !toolSchemaRequestMetaObject(meta) {
		return Credentials{}, ErrInvalid
	}
	version, _ := toolCallMember(meta, toolCallRevisionKey)
	if version != Str(toolCallProtocolRevision) {
		return Credentials{}, ErrInvalid
	}
	for _, member := range meta {
		if toolCallForbiddenOverrideKey(member.Key) {
			return Credentials{}, ErrInvalid
		}
		if toolCallFixedMetadataKey(member.Key) {
			continue
		}
		found := false
		for _, allowed := range ctx.TransitMetadataKeys {
			if member.Key == allowed {
				found = true
				break
			}
		}
		if !found {
			return Credentials{}, ErrInvalid
		}
	}
	carrier, present := toolCallMember(meta, toolCallCredentialKey)
	pair, ok := carrier.(Obj)
	if !present || !ok || !toolCallClosedObject(pair, []string{"grant", "proof"}, nil) {
		return Credentials{}, ErrInvalid
	}
	grantValue, _ := toolCallMember(pair, "grant")
	proofValue, _ := toolCallMember(pair, "proof")
	grant, grantOK := grantValue.(Str)
	proof, proofOK := proofValue.(Str)
	// scanCompact is the existing bounded three-segment pre-hash gate. It does
	// not decode credentials, choose their profile, or verify their signatures.
	if !grantOK || !proofOK || scanCompact(string(grant), b) != nil || scanCompact(string(proof), b) != nil {
		return Credentials{}, ErrInvalid
	}
	capabilities, _ := toolCallMember(meta, toolCallCapabilitiesKey)
	for _, path := range ctx.RequiredCapabilities {
		current := capabilities
		for _, key := range path {
			object, ok := current.(Obj)
			if !ok {
				return Credentials{}, ErrInvalid
			}
			next, found := toolCallMember(object, key)
			if !found {
				return Credentials{}, ErrInvalid
			}
			current = next
		}
		// Presence is sufficient here. Known named capability schemas were already
		// checked above; unknown custom terminals retain the OPEN schema's values,
		// including null, false, fractional numbers, strings, arrays, and objects.
	}
	return Credentials{Grant: string(grant), Proof: string(proof)}, nil
}

func toolCallFixedMetadataKey(key string) bool {
	switch key {
	case toolCallCredentialKey, toolCallRevisionKey, toolCallCapabilitiesKey,
		toolCallClientInfoKey, toolCallLoggingKey, "progressToken":
		return true
	default:
		return false
	}
}

// These are literal override/skip names named by the ruled note and existing
// authored refusal matrix. They cannot be reclassified by listing them as
// transit keys. There is no substring, case-folding, or vendor-name blacklist.
func toolCallForbiddenOverrideKey(key string) bool {
	switch key {
	case "name", "arguments", "projection", "format", "artifact_format", "authority", "skip-check":
		return true
	default:
		return false
	}
}

func toolCallMember(object Obj, key string) (Value, bool) {
	for _, member := range object {
		if member.Key == key {
			return member.Val, true
		}
	}
	return nil, false
}
func toolCallClosedObject(object Obj, required, optional []string) bool {
	for _, key := range required {
		if _, present := toolCallMember(object, key); !present {
			return false
		}
	}
	for _, member := range object {
		allowed := false
		for _, key := range required {
			if member.Key == key {
				allowed = true
				break
			}
		}
		if !allowed {
			for _, key := range optional {
				if member.Key == key {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func toolCallIJSON(value Value) bool {
	switch v := value.(type) {
	case Null, Bool, Int, Float:
		return true
	case Str:
		return toolCallCharacterString(string(v))
	case Arr:
		for _, item := range v {
			if !toolCallIJSON(item) {
				return false
			}
		}
		return true
	case Obj:
		for _, member := range v {
			if !toolCallCharacterString(member.Key) || !toolCallIJSON(member.Val) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
func toolCallCharacterString(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r >= 0xfdd0 && r <= 0xfdef || r&0xffff == 0xfffe || r&0xffff == 0xffff {
			return false
		}
	}
	return true
}
