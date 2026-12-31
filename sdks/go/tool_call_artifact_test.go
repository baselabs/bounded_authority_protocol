// Tool-call constructor contract tests. Real signing/verification and OS-pipe
// composition are separate from operational MCP peer/replay authority.
// OBSERVED pinned MCP JSON: commit dae694f61a31f7a3ec2af3aff709e11f70f61e48,
// SHA256 ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203.
// Observed schema dialect: https://json-schema.org/draft/2020-12/schema.
// Recursive refs resolve 29 definitions: CallToolRequestParams, RequestMetaObject,
// InputResponses, InputResponse, CreateMessageResult, ListRootsResult, ElicitResult,
// ClientCapabilities, JSONObject, JSONValue, Implementation, Icon, LoggingLevel,
// ProgressToken, MetaObject, TextContent, ImageContent, AudioContent, ToolUseContent,
// ToolResultContent, SamplingMessageContentBlock, Role, Root, Annotations,
// ContentBlock, ResourceLink, EmbeddedResource, TextResourceContents, BlobResourceContents.
// InputResponse is anyOf three defined result shapes, never unconstrained any.
// JSONValue permits object/array/string/integer/boolean, not null/fractional values.
// ElicitResult.content permits strings/integers/booleans or string arrays.
// ClientCapabilities is explicitly OPEN; additional custom capabilities are valid.
// Known capability settings referencing JSONObject retain its recursive restrictions.
// MetaObject prefix reservation concerns SECOND label mcp/modelcontextprotocol;
// com.example.mcp/ is not reserved. Names may be empty; prefixes must be present
// for capabilities.extensions keys. Metadata names are not arbitrary JSON keys.
// format:uri and format:byte are schema annotations, not implicitly new URI/base64
// assertions. Explicit Root.uri prose MUST file:// is a separate requirement.
// URI/byte annotations do not add format assertions in this binding.
// Root.uri retains its independently explicit file:// prose requirement.
// Rule for RPC IDs explicitly refuses Float even if mathematically integral.
// JSON Schema integer under referenced types has numeric (not lexical) semantics.
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

var _ func([]byte, ToolCallContext, *Bounds) (PreparedToolCall, error) = PrepareToolCall

const toolFormat = "io.bounded-authority/mcp-tool-call"
const toolCarriage = "io.bounded-authority/capability-authorization"
const toolRevision = "2026-07-28"
const toolVersionMeta = "io.modelcontextprotocol/protocolVersion"
const toolCapsMeta = "io.modelcontextprotocol/clientCapabilities"

// This independent raw-frame builder performs no acceptance/schema simulation.
// Only trusted generated strings pass toolQuote; malformed raw frames bypass it.
func toolQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}
func toolFrame(c Credentials, members, capabilities, extraMeta string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":"request","method":"tools/call","params":{"_meta":{` +
		toolQuote(toolCarriage) + `:{"grant":` + toolQuote(c.Grant) + `,"proof":` + toolQuote(c.Proof) + `},` +
		toolQuote(toolVersionMeta) + `:` + toolQuote(toolRevision) + `,` + toolQuote(toolCapsMeta) + `:` + capabilities + extraMeta + `},` + members + `}}`)
}
func toolContext() ToolCallContext {
	return ToolCallContext{ArtifactFormat: toolFormat, Operation: "ingest"}
}
func toolMember(v Value, key string) (Value, bool) {
	o, ok := v.(Obj)
	if !ok {
		return nil, false
	}
	for _, m := range o {
		if m.Key == key {
			return m.Val, true
		}
	}
	return nil, false
}
func toolCheckProjection(t *testing.T, p PreparedToolCall) {
	t.Helper()
	decoded, err := JsonDecode(p.Artifact, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, p.DispatchParameters) {
		t.Fatal("dispatch differs from received canonical artifact")
	}
	if _, ok := toolMember(decoded, "_meta"); ok {
		t.Fatal("top-level metadata reached dispatch")
	}
	args, present := toolMember(decoded, "arguments")
	if !present {
		args = Obj{}
	}
	if !reflect.DeepEqual(args, p.CastArguments) {
		t.Fatal("projection retained pre-canonical numeric tags")
	}
	digest, err := ArtifactDigest(p.Artifact, nil)
	if err != nil || digest != p.ArtifactDigest {
		t.Fatal("artifact digest correspondence")
	}
	if p.ArtifactFormat != toolFormat || p.Operation == "" || p.Verification != DecodeVerificationNotEvaluated {
		t.Fatal("preparation identity/marker")
	}
	name, _ := toolMember(decoded, "name")
	if name != Str(p.Operation) {
		t.Fatal("operation differs from canonical dispatch name")
	}
}
func toolPrepare(t *testing.T, raw []byte, ctx ToolCallContext, b *Bounds) PreparedToolCall {
	t.Helper()
	p, err := PrepareToolCall(raw, ctx, b)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	return p
}
func toolRefuse(t *testing.T, raw []byte, ctx ToolCallContext, b *Bounds) {
	t.Helper()
	p, err := PrepareToolCall(raw, ctx, b)
	if err != ErrInvalid || !reflect.DeepEqual(p, PreparedToolCall{}) {
		t.Fatalf("nonclosed preparation refusal: %#v %v", p, err)
	}
	// A zero result is NOT evidence of zero hash calls. Real Go hash-call
	// observation still needs an executed nonmock instrument before that claim.
}

type toolArrival struct {
	credentials    Credentials
	expected       ExpectedArtifact
	proof          DetachedArtifactProof
	issuer, holder ed25519.PrivateKey
	members        string
}

func toolArrivalFor(t *testing.T, members string) toolArrival {
	return toolArrivalForOperation(t, members, "ingest")
}
func toolArrivalForOperation(t *testing.T, members, operation string) toolArrival {
	t.Helper()
	c, e, p, is, hs := artifactFixture(t)
	if operation != "ingest" {
		operations := Arr{Obj{{Key: "name", Val: Str(operation)}, {Key: "selectors", Val: Arr{Obj{{Key: "kind", Val: Str("all")}}}}}}
		c.Grant = artifactReplace(t, c.Grant, false, "operations", operations, is)
		p.Operation, e.Operation = operation, operation
	}
	a := toolArrival{c, e, p, is, hs, members}
	// Initial carrier bytes are actual signed credentials, not placeholder tokens.
	// Preparation does not assert their verification. Replace the proof after
	// deriving the canonical artifact to avoid digest/carriage circularity.
	x := toolPrepare(t, toolFrame(c, members, `{}`, ""), ToolCallContext{ArtifactFormat: toolFormat, Operation: operation}, nil)
	a.proof.ArtifactDigest, a.expected.ArtifactDigest = x.ArtifactDigest, x.ArtifactDigest
	a.proof.ArtifactFormat, a.expected.ArtifactFormat = toolFormat, toolFormat
	a.proof.CastArguments, a.expected.CastArguments = x.CastArguments, x.CastArguments
	a.resign(t)
	return a
}
func (a *toolArrival) resign(t *testing.T) {
	t.Helper()
	a.proof.GrantCompact = a.credentials.Grant
	si, err := DetachedArtifactProofSigningInput(a.proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.credentials.Proof, err = AssembleDetachedArtifactCompact(si, ed25519.Sign(a.holder, signingInputMessage(si)), nil)
	if err != nil {
		t.Fatal(err)
	}
}
func (a toolArrival) receive(t *testing.T, raw []byte, ctx ToolCallContext) PreparedToolCall {
	t.Helper()
	p := toolPrepare(t, raw, ctx, nil)
	toolCheckProjection(t, p)
	if p.Credentials != a.credentials {
		t.Fatal("raw carried credentials changed")
	}
	e := a.expected
	e.ArtifactDigest = p.ArtifactDigest
	e.ArtifactFormat = ctx.ArtifactFormat
	e.Operation = ctx.Operation
	e.CastArguments = p.CastArguments
	f, err := CheckDetachedArtifactEnvelope(p.Credentials, e)
	if err != nil || f.Authorization != AuthorizationNotEvaluated || f.ArtifactDigest != p.ArtifactDigest {
		t.Fatal("real detached verification", err)
	}
	return p
}

func TestToolCallRealPipeAndClosedOutput(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"amount":3,"_meta":{"arguments":"signed data"}}`)
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	written := make(chan error, 1)
	go func() {
		_, err := w.Write(raw)
		if closeErr := w.Close(); err == nil {
			err = closeErr
		}
		written <- err
	}()
	received, err := io.ReadAll(io.LimitReader(r, int64(BoundsMaximum().JSONBytes)+1))
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, raw) {
		t.Fatal("actual pipe changed bytes")
	}
	p := a.receive(t, received, toolContext())
	if nested, ok := toolMember(p.CastArguments, "_meta"); !ok || nested == nil {
		t.Fatal("nested signed metadata was stripped")
	}
	for _, tc := range []struct {
		value any
		names []string
	}{
		{ToolCallContext{}, []string{"ArtifactFormat", "Operation", "RequiredCapabilities", "TransitMetadataKeys"}},
		{PreparedToolCall{}, []string{"Artifact", "ArtifactDigest", "ArtifactFormat", "Operation", "CastArguments", "Credentials", "DispatchParameters", "Verification"}},
	} {
		typ := reflect.TypeOf(tc.value)
		if typ.NumField() != len(tc.names) {
			t.Fatal("open public shape")
		}
		for _, n := range tc.names {
			if _, ok := typ.FieldByName(n); !ok {
				t.Fatal("missing field", n)
			}
		}
	}
	// The drill proves OS-pipe composition, not live MCP-peer acceptance, replay,
	// uniqueness, authorization, real effect dispatch, or host round association.
}

func TestToolCallCanonicalProjectionAndFloatSelector(t *testing.T) {
	var artifacts [][]byte
	for _, lexeme := range []string{"3", "3.0", "3e0"} {
		a := toolArrivalFor(t, `"name":"ingest","arguments":{"amount":`+lexeme+`}`)
		p := a.receive(t, toolFrame(a.credentials, a.members, `{}`, ""), toolContext())
		amount, ok := toolMember(p.CastArguments, "amount")
		if !ok || !reflect.DeepEqual(amount, Int(3)) {
			t.Fatal("canonical integer projection")
		}
		artifacts = append(artifacts, p.Artifact)
	}
	if !bytes.Equal(artifacts[0], artifacts[1]) || !bytes.Equal(artifacts[1], artifacts[2]) {
		t.Fatal("equivalent canonical artifact")
	}
	for _, lexeme := range []string{"3.0", "3.5"} {
		a := toolArrivalFor(t, `"name":"ingest","arguments":{"amount":`+lexeme+`}`)
		// Keep the bound fractional so grant JCS preserves its float tag.
		selector := Obj{{Key: "kind", Val: Str("gte")}, {Key: "path", Val: Arr{Str("amount")}}, {Key: "value", Val: Float(3.25)}}
		operations := Arr{Obj{{Key: "name", Val: Str("ingest")}, {Key: "selectors", Val: Arr{selector}}}}
		a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, "operations", operations, a.issuer)
		a.resign(t)
		p := toolPrepare(t, toolFrame(a.credentials, a.members, `{}`, ""), toolContext(), nil)
		e := a.expected
		e.CastArguments = p.CastArguments
		e.ArtifactDigest = p.ArtifactDigest
		_, err := CheckDetachedArtifactEnvelope(p.Credentials, e)
		if lexeme == "3.0" {
			if err != ErrInvalid {
				t.Fatal("float selector matched canonical integer")
			}
		} else if err != nil {
			t.Fatal("float selector refused actual fractional value", err)
		}
	}
}

func TestToolCallMetadataExclusionUsesRealResigning(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"amount":3}`)
	ctx := toolContext()
	ctx.TransitMetadataKeys = []string{"com.example/trace", "com.example.mcp/trace"}
	base := a.receive(t, toolFrame(a.credentials, a.members, `{}`, ""), ctx)
	for _, extra := range []string{
		`,"progressToken":"progress"`, `,"progressToken":7`, `,"progressToken":3.0`,
		`,"io.modelcontextprotocol/logLevel":"debug"`, `,"io.modelcontextprotocol/logLevel":"warning"`,
		`,"com.example/trace":{"trace":"received"}`, `,"com.example.mcp/trace":[1,true,null]`,
		`,"io.modelcontextprotocol/clientInfo":{"name":"client","version":"release","vendor":"display"}`,
	} {
		p := a.receive(t, toolFrame(a.credentials, a.members, `{}`, extra), ctx)
		if !bytes.Equal(base.Artifact, p.Artifact) || base.ArtifactDigest != p.ArtifactDigest {
			t.Fatal("excluded metadata changed artifact")
		}
	}
	x := a
	x.proof.HasNonce, x.proof.Nonce = true, "fresh-challenge"
	x.expected.Nonce = NonceRequired(x.proof.Nonce)
	x.proof.ProofID = "fresh-proof"
	x.resign(t)
	changed := x.receive(t, toolFrame(x.credentials, x.members, `{}`, ""), ctx)
	if changed.Credentials.Proof == base.Credentials.Proof || !bytes.Equal(changed.Artifact, base.Artifact) {
		t.Fatal("actual carriage change not excluded")
	}
	for _, unknown := range []string{"name", "arguments", "skip-check", "artifact_format", "projection", "authority", "com.example/unlisted", "io.bounded-authority/override"} {
		extra := `,` + toolQuote(unknown) + `:true`
		toolRefuse(t, toolFrame(a.credentials, a.members, `{}`, extra), ctx, nil)
	}
}

func TestToolCallSchemaInputResponseUnionAndRecursiveContents(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	valid := []string{
		`{}`, `{"elicitation":{"action":"accept","content":{"text":"x","count":3,"ok":true,"choices":["a","b"]}}}`,
		`{"elicitation":{"action":"decline"}}`, `{"elicitation":{"action":"cancel"}}`,
		`{"roots":{"roots":[{"uri":"file:///received","name":"root","_meta":{"com.example/data":true}}]}}`,
		`{"sampling":{"role":"assistant","model":"model","content":{"type":"text","text":"received"}}}`,
		`{"sampling":{"role":"user","model":"model","content":{"type":"image","data":"eA==","mimeType":"image/png"}}}`,
		`{"sampling":{"role":"assistant","model":"model","content":{"type":"audio","data":"eA==","mimeType":"audio/wav"}}}`,
		`{"sampling":{"role":"assistant","model":"model","content":{"type":"tool_use","id":"use","name":"tool","input":{"value":null}}}}`,
		`{"sampling":{"role":"assistant","model":"model","content":{"type":"tool_result","toolUseId":"use","isError":false,"structuredContent":null,"content":[{"type":"text","text":"x","annotations":{"audience":["user"],"priority":0.5,"lastModified":"received"}},{"type":"resource_link","name":"link","uri":"https://example.test/item","size":7,"icons":[{"src":"https://example.test/icon","sizes":["any"],"theme":"dark"}]},{"type":"resource","resource":{"uri":"file:///received","text":"actual input"}},{"type":"resource","resource":{"uri":"file:///received","blob":"eA=="}}]}}}`,
		`{"sampling":{"role":"assistant","model":"model","content":[{"type":"text","text":"x"},{"type":"tool_use","id":"use","name":"tool","input":{}}]}}`,
		// anyOf: matching ListRootsResult is sufficient; an extra unrelated action
		// is not a discriminator and must not force every branch to match.
		`{"union":{"roots":[],"action":"not-an-elicitation-action"}}`,
	}
	for i, responses := range valid {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			members := `"name":"ingest","inputResponses":` + responses
			p := toolPrepare(t, toolFrame(a.credentials, members, `{}`, ""), toolContext(), nil)
			toolCheckProjection(t, p)
		})
	}
	invalid := []string{`[]`, `null`, `1`, `{"x":{}}`, `{"x":"opaque"}`,
		`{"x":{"action":"other"}}`, `{"x":{"action":"accept","content":{"bad":null}}}`,
		`{"x":{"action":"accept","content":{"bad":1.5}}}`, `{"x":{"action":"accept","content":{"bad":[1]}}}`,
		`{"x":{"roots":{}}}`, `{"x":{"roots":[{}]}}`, `{"x":{"roots":[{"uri":"https://example.test/not-file"}]}}`,
		`{"x":{"role":"system","model":"m","content":{"type":"text","text":"x"}}}`,
		`{"x":{"role":"assistant","content":{"type":"text","text":"x"}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"text"}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"other","text":"x"}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"image","data":"eA=="}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"audio","data":"eA==","mimeType":3}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"tool_use","id":"i","name":"n","input":[]}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","content":[],"isError":3}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[{"type":"resource","resource":{"uri":"file:///x"}}]}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"text","text":"x","annotations":{"priority":1.1}}}}`,
	}
	for i, responses := range invalid {
		t.Run(fmt.Sprintf("invalid-%d", i), func(t *testing.T) {
			toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":`+responses, `{}`, ""), toolContext(), nil)
		})
	}
	// format-only URI/byte annotation cases are not classified here. Root.uri's
	// file:// MUST above is explicit prose, not a generic format assertion.
}

func TestToolCallCapabilitiesAndImplementationSchema(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	ctx := toolContext()
	valid := []string{`{}`, `{"roots":{}}`, `{"sampling":{"context":{},"tools":{}}}`, `{"elicitation":{"form":{},"url":{}}}`, `{"experimental":{"feature":{"nested":[1,"x",true]}}}`, `{"extensions":{"com.example/feature":{"settings":{"enabled":true}}}}`, `{"com.example/custom":{"value":null,"fraction":0.5}}`}
	for _, caps := range valid {
		p := toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
		toolCheckProjection(t, p)
	}
	for _, caps := range []string{`null`, `[]`, `true`, `{"roots":true}`, `{"sampling":{"tools":true}}`, `{"elicitation":{"form":[]}}`, `{"experimental":{"feature":true}}`, `{"extensions":{"com.example/feature":{"null":null}}}`, `{"extensions":{"com.example/feature":{"fraction":1.5}}}`, `{"extensions":{"missing-prefix":{}}}`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	}
	ctx.RequiredCapabilities = [][]string{{"sampling", "tools"}, {"extensions", "com.example/feature"}}
	caps := `{"sampling":{"tools":{}},"extensions":{"com.example/feature":{}}}`
	toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	for _, missing := range []string{`{}`, `{"sampling":{}}`, `{"extensions":{"com.example/feature":{}}}`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, missing, ""), ctx, nil)
	}
	for _, paths := range [][][]string{{{}}} {
		x := ctx
		x.RequiredCapabilities = paths
		toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), x, nil)
	}
	// Empty segments are valid keys; these specific declarations omit them.
	for _, paths := range [][][]string{{{""}}, {{"sampling", ""}}} {
		x := ctx
		x.RequiredCapabilities = paths
		toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), x, nil)
	}
	b, err := BoundsNew(map[string]int{"path_segments": 1})
	if err != nil {
		t.Fatal(err)
	}
	toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, &b)
	ctx = toolContext()
	info := `,"io.modelcontextprotocol/clientInfo":{"name":"client","version":"release","websiteUrl":"https://example.test","icons":[{"src":"data:image/png;base64,eA==","mimeType":"image/png","sizes":["any","48x48"],"theme":"light"}]}`
	toolPrepare(t, toolFrame(a.credentials, a.members, `{}`, info), ctx, nil)
	for _, info := range []string{`null`, `{}`, `{"name":"client"}`, `{"name":3,"version":"release"}`, `{"name":"c","version":"r","icons":[{}]}`, `{"name":"c","version":"r","icons":[{"src":"https://example.test","theme":"other"}]}`, `{"name":"c","version":"r","icons":[{"src":7}]}`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, `{}`, `,"io.modelcontextprotocol/clientInfo":`+info), ctx, nil)
	}
	for _, level := range []string{"alert", "critical", "debug", "emergency", "error", "info", "notice", "warning"} {
		toolPrepare(t, toolFrame(a.credentials, a.members, `{}`, `,"io.modelcontextprotocol/logLevel":`+toolQuote(level)), ctx, nil)
	}
	for _, value := range []string{`"verbose"`, `null`, `3`, `true`, `[]`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, `{}`, `,"io.modelcontextprotocol/logLevel":`+value), ctx, nil)
	}
}

func TestToolCallClosedFrameMetadataAndContext(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{}`)
	ctx := toolContext()
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	for _, id := range []string{`"id"`, `0`, `-7`} {
		changed := bytes.Replace(raw, []byte(`"id":"request"`), []byte(`"id":`+id), 1)
		toolPrepare(t, changed, ctx, nil)
	}
	for _, id := range []string{`null`, `true`, `3.0`, `3e0`, `[]`, `{}`} {
		toolRefuse(t, bytes.Replace(raw, []byte(`"id":"request"`), []byte(`"id":`+id), 1), ctx, nil)
	}
	bad := [][]byte{nil, []byte(`[]`), []byte(`null`), append(append([]byte{}, raw...), []byte(` {}`)...),
		bytes.Replace(raw, []byte(`"id":"request",`), nil, 1),
		bytes.Replace(raw, []byte(`"jsonrpc":"2.0"`), []byte(`"jsonrpc":"1.0"`), 1),
		bytes.Replace(raw, []byte(`"method":"tools/call"`), []byte(`"method":"tools/list"`), 1),
		bytes.Replace(raw, []byte(`"method":"tools/call"`), []byte(`"result":{}`), 1),
		bytes.Replace(raw, []byte(`"id":"request"`), []byte(`"id":"request","extra":true`), 1),
		bytes.Replace(raw, []byte(`"name":"ingest"`), []byte(`"name":"other"`), 1),
		bytes.Replace(raw, []byte(`"arguments":{}`), []byte(`"arguments":null`), 1),
		bytes.Replace(raw, []byte(`"arguments":{}`), []byte(`"arguments":[]`), 1),
		toolFrame(a.credentials, `"name":"ingest","unknown":true`, `{}`, ""),
		toolFrame(a.credentials, `"arguments":{}`, `{}`, ""),
		toolFrame(a.credentials, `"name":"ingest","requestState":3`, `{}`, ""),
	}
	for i, b := range bad {
		t.Run(fmt.Sprint(i), func(t *testing.T) { toolRefuse(t, b, ctx, nil) })
	}
	for _, version := range []string{`"wrong"`, `3`, `null`} {
		old := toolQuote(toolVersionMeta) + `:` + toolQuote(toolRevision)
		toolRefuse(t, bytes.Replace(raw, []byte(old), []byte(toolQuote(toolVersionMeta)+`:`+version), 1), ctx, nil)
	}
	toolRefuse(t, bytes.Replace(raw, []byte(toolQuote(toolVersionMeta)+`:`+toolQuote(toolRevision)+`,`), nil, 1), ctx, nil)
	toolRefuse(t, bytes.Replace(raw, []byte(toolQuote(toolCapsMeta)+`:{}`), []byte(toolQuote(toolCapsMeta)+`:null`), 1), ctx, nil)
	toolRefuse(t, bytes.Replace(raw, []byte(`,`+toolQuote(toolCapsMeta)+`:{}`), nil, 1), ctx, nil)
	pair := `{"grant":` + toolQuote(a.credentials.Grant) + `,"proof":` + toolQuote(a.credentials.Proof) + `}`
	for _, carrier := range []string{`null`, `[]`, `{}`, `{"grant":"","proof":""}`, `{"grant":3,"proof":true}`, `{"grant":` + toolQuote(a.credentials.Grant) + `}`, `{"grant":` + toolQuote(a.credentials.Grant) + `,"proof":` + toolQuote(a.credentials.Proof) + `,"override":true}`} {
		toolRefuse(t, bytes.Replace(raw, []byte(pair), []byte(carrier), 1), ctx, nil)
	}
	toolRefuse(t, bytes.Replace(raw, []byte(toolQuote(toolCarriage)), []byte(`"com.example/alternate-carrier"`), 1), ctx, nil)
	for _, change := range []func(*ToolCallContext){func(c *ToolCallContext) { c.ArtifactFormat = "unknown-format" }, func(c *ToolCallContext) { c.Operation = "other" }, func(c *ToolCallContext) { c.Operation = "bad\toperation" }} {
		x := ctx
		change(&x)
		toolRefuse(t, raw, x, nil)
	}
	for _, key := range []string{"progressToken", toolVersionMeta, "io.bounded-authority/trace", "dev.mcp/trace", "org.modelcontextprotocol.api/trace", "1bad.example/trace", "com.bad-/trace", "com.example/_bad"} {
		x := ctx
		x.TransitMetadataKeys = []string{key}
		toolRefuse(t, raw, x, nil)
	}
	x := ctx
	for i := 0; i < 16; i++ {
		x.TransitMetadataKeys = append(x.TransitMetadataKeys, fmt.Sprintf("com.example/trace%d", i))
	}
	toolPrepare(t, raw, x, nil)
	x.TransitMetadataKeys = append(x.TransitMetadataKeys, "com.example/extra")
	toolRefuse(t, raw, x, nil)
	for _, token := range []string{`null`, `true`, `3.5`, `[]`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, `{}`, `,"progressToken":`+token), ctx, nil)
	}
}

func toolEscapedRune(r rune) string {
	if r <= 0xffff {
		return fmt.Sprintf(`"\u%04x"`, r)
	}
	hi, lo := utf16.EncodeRune(r)
	return fmt.Sprintf(`"\u%04x\u%04x"`, hi, lo)
}
func TestToolCallIJSONWholeFrameBeforeConstruction(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"value":"SAFE"}`)
	ctx := toolContext()
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	bad := [][]byte{
		bytes.Replace(raw, []byte(`"name":"ingest"`), []byte(`"name":"ingest","name":"ingest"`), 1),
		bytes.Replace(raw, []byte(`"name":"ingest"`), []byte(`"name":"ingest","na\u006de":"ingest"`), 1),
		bytes.Replace(raw, []byte(`"value":"SAFE"`), []byte(`"value":"x","\u0076alue":"y"`), 1),
		bytes.Replace(raw, []byte(`"grant":`), []byte(`"grant":"duplicate","grant":`), 1),
		bytes.Replace(raw, []byte(`"SAFE"`), []byte(`"\ud800"`), 1), bytes.Replace(raw, []byte(`"SAFE"`), []byte(`"\udfff"`), 1),
		bytes.Replace(raw, []byte("SAFE"), []byte{0xff}, 1),
	}
	for _, number := range []string{"9007199254740992", "-9007199254740992", "1e100", "-1e100", "NaN", "Infinity", "-Infinity"} {
		bad = append(bad, bytes.Replace(raw, []byte(`"SAFE"`), []byte(number), 1))
	}
	for i, b := range bad {
		t.Run(fmt.Sprint(i), func(t *testing.T) { toolRefuse(t, b, ctx, nil) })
	}
	var noncharacters []rune
	for r := rune(0xfdd0); r <= 0xfdef; r++ {
		noncharacters = append(noncharacters, r)
	}
	for plane := rune(0); plane <= 16; plane++ {
		noncharacters = append(noncharacters, plane*0x10000+0xfffe, plane*0x10000+0xffff)
	}
	for _, r := range noncharacters {
		for _, encoded := range []string{toolQuote(string(r)), toolEscapedRune(r)} {
			// The capability object is open, so the excluded key/value cases would
			// otherwise be schema-valid: refusal is diagnostic of the I-JSON gate.
			for _, frame := range [][]byte{
				toolFrame(a.credentials, `"name":"ingest","arguments":{"value":`+encoded+`}`, `{}`, ""),
				toolFrame(a.credentials, `"name":"ingest","arguments":{`+encoded+`:"x"}`, `{}`, ""),
				toolFrame(a.credentials, `"name":"ingest"`, `{"com.example/custom":{"value":`+encoded+`}}`, ""),
				toolFrame(a.credentials, `"name":"ingest"`, `{`+encoded+`:{}}`, ""),
			} {
				toolRefuse(t, frame, ctx, nil)
			}
		}
	}
	for _, r := range []rune{0xfdcf, 0xfdf0, 0xfffd, 0x1fffd, 0x10fffd} {
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","arguments":{"value":`+toolQuote(string(r))+`}`, `{}`, ""), ctx, nil)
	}
	// Integration still needs positive-controlled real hash/JCS entry
	// observation before any zero-call ordering claim.
}

func TestToolCallCoveredParametersAndInputRounds(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"value":"one"},"inputResponses":{"round":{"action":"accept","content":{"value":"one"}}},"requestState":"state-one"`)
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	base := a.receive(t, raw, toolContext())
	again := toolPrepare(t, append(append([]byte{}, raw...), []byte(" \n")...), toolContext(), nil)
	if !bytes.Equal(base.Artifact, again.Artifact) || base.ArtifactDigest != again.ArtifactDigest {
		t.Fatal("identical resend identity")
	}
	for _, pair := range [][2]string{{`"value":"one"`, `"value":"two"`}, {`"content":{"value":"one"}`, `"content":{"value":"two"}`}, {`"state-one"`, `"state-two"`}} {
		x := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		p := toolPrepare(t, x, toolContext(), nil)
		if bytes.Equal(base.Artifact, p.Artifact) || base.ArtifactDigest == p.ArtifactDigest {
			t.Fatal("covered parameter omitted")
		}
		if pair[0] != `"value":"one"` && !reflect.DeepEqual(base.CastArguments, p.CastArguments) {
			t.Fatal("round data entered request-digest projection")
		}
	}
	other := bytes.Replace(raw, []byte(`"name":"ingest"`), []byte(`"name":"ingest-other"`), 1)
	ctx := toolContext()
	ctx.Operation = "ingest-other"
	p := toolPrepare(t, other, ctx, nil)
	if bytes.Equal(base.Artifact, p.Artifact) || base.ArtifactDigest == p.ArtifactDigest {
		t.Fatal("name omitted")
	}
	omitted := toolPrepare(t, toolFrame(a.credentials, `"name":"ingest"`, `{}`, ""), toolContext(), nil)
	empty := toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","arguments":{}`, `{}`, ""), toolContext(), nil)
	if !reflect.DeepEqual(omitted.CastArguments, Obj{}) || !reflect.DeepEqual(empty.CastArguments, Obj{}) || bytes.Equal(omitted.Artifact, empty.Artifact) {
		t.Fatal("omitted arguments lost byte identity")
	}
	// New invocation/round association/duplicate handling/final-only dispatch are
	// host responsibilities; this pure preparation test does not simulate them.
}

func toolPadSignedCompact(t *testing.T, compact string, key ed25519.PrivateKey, target int) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	header, err := Base64urlDecode(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Base64urlDecode(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	for h := 0; h < 3; h++ {
		protected := Base64urlEncode(append(append([]byte{}, header...), bytes.Repeat([]byte(" "), h)...))
		encodedLength := target - len(protected) - 2 - 86
		rawLength := encodedLength * 3 / 4
		if encodedLength <= 0 || (rawLength*8+5)/6 != encodedLength || rawLength < len(payload) {
			continue
		}
		body := Base64urlEncode(append(append([]byte{}, payload...), bytes.Repeat([]byte(" "), rawLength-len(payload))...))
		message := protected + "." + body
		out := message + "." + Base64urlEncode(ed25519.Sign(key, []byte(message)))
		if len(out) != target {
			t.Fatal("real signed compact length")
		}
		return out
	}
	t.Fatal("could not construct exact signed compact length")
	return ""
}
func TestToolCallCarriedStringAndAggregateCeilings(t *testing.T) {
	ctx := toolContext()
	for _, field := range []string{"grant", "proof", "requestState"} {
		for _, size := range []int{8192, 8193} {
			t.Run(fmt.Sprintf("%s-%d", field, size), func(t *testing.T) {
				a := toolArrivalFor(t, `"name":"ingest","arguments":{"amount":3}`)
				if field == "grant" {
					a.credentials.Grant = toolPadSignedCompact(t, a.credentials.Grant, a.issuer, size)
					a.resign(t)
				}
				if field == "proof" {
					a.credentials.Proof = toolPadSignedCompact(t, a.credentials.Proof, a.holder, size)
				}
				// Positive native control isolates the binding's carried-string ceiling
				// from crypto/compact semantics; these are genuine signatures on actual JSON.
				if _, err := CheckDetachedArtifactEnvelope(a.credentials, a.expected); err != nil {
					t.Fatal("native control", err)
				}
				members := a.members
				if field == "requestState" {
					members += `,"requestState":` + toolQuote(strings.Repeat("s", size))
				}
				raw := toolFrame(a.credentials, members, `{}`, "")
				if size == 8192 {
					toolPrepare(t, raw, ctx, nil)
				} else {
					toolRefuse(t, raw, ctx, nil)
				}
			})
		}
	}
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"value":"`+strings.Repeat("x", 1000)+`"}`)
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	base := a.receive(t, raw, ctx)
	projected, err := JcsEncode(Arr{Str(ctx.Operation), typedProjection(base.CastArguments)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jcsLimit := len(base.Artifact)
	if len(projected) > jcsLimit {
		jcsLimit = len(projected)
	}
	for _, tc := range []struct {
		key   string
		exact int
	}{{"json_bytes", len(raw)}, {"jcs_bytes", jcsLimit}, {"artifact_bytes", len(base.Artifact)}, {"string_bytes", 1000}} {
		b, err := BoundsNew(map[string]int{tc.key: tc.exact})
		if err != nil {
			t.Fatal(err)
		}
		toolPrepare(t, raw, ctx, &b)
		b, err = BoundsNew(map[string]int{tc.key: tc.exact - 1})
		if err != nil {
			t.Fatal(err)
		}
		toolRefuse(t, raw, ctx, &b)
	}
	maximum := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), 65536-len(raw))...)
	toolPrepare(t, maximum, ctx, nil)
	toolRefuse(t, append(maximum, ' '), ctx, nil)
	for _, b := range []Bounds{{}, func() Bounds { b := BoundsMaximum(); b.JSONBytes = 65537; return b }(), func() Bounds { b := BoundsMaximum(); b.DigestBytes = 31; return b }()} {
		toolRefuse(t, raw, ctx, &b)
	}
}

func toolNodeCount(v Value) int {
	n := 1
	switch x := v.(type) {
	case Arr:
		for _, v := range x {
			n += toolNodeCount(v)
		}
	case Obj:
		for _, m := range x {
			n += toolNodeCount(m.Val)
		}
	}
	return n
}
func TestToolCallStructuralAndProjectedBounds(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"values":[7]}`)
	ctx := toolContext()
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	// Raw frame depth is four; projected P reaches six. The tightened refusal
	// below therefore reaches the inherited typed projection, not an earlier JWK.
	b, err := BoundsNew(map[string]int{"depth": 6})
	if err != nil {
		t.Fatal(err)
	}
	toolPrepare(t, raw, ctx, &b)
	b, err = BoundsNew(map[string]int{"depth": 5})
	if err != nil {
		t.Fatal(err)
	}
	toolRefuse(t, raw, ctx, &b)
	for _, tc := range []struct {
		key     string
		exact   int
		members string
	}{
		// The fixed format is longer than the tool name, isolating its context bound.
		{"operation_bytes", len(toolFormat), a.members},
		{"object_members", 6, `"name":"ingest","arguments":{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6}`},
		{"array_items", 4, `"name":"ingest","arguments":{"values":[1,2,3,4]}`},
		{"key_bytes", 80, `"name":"ingest","arguments":{` + toolQuote(strings.Repeat("k", 80)) + `:1}`},
	} {
		r := toolFrame(a.credentials, tc.members, `{}`, "")
		b, err := BoundsNew(map[string]int{tc.key: tc.exact})
		if err != nil {
			t.Fatal(err)
		}
		positive := toolPrepare(t, r, ctx, &b)
		if tc.key == "operation_bytes" {
			if len(ctx.Operation) > tc.exact-1 {
				t.Fatal("format-bound case must leave the operation in bounds")
			}
			toolCheckProjection(t, positive)
		}
		b, err = BoundsNew(map[string]int{tc.key: tc.exact - 1})
		if err != nil {
			t.Fatal(err)
		}
		toolRefuse(t, r, ctx, &b)
		if tc.key == "operation_bytes" {
			t.Logf("TOOL_CALL_FIXED_FORMAT_BOUND exact=%d accepted one_below=%d refused operation_bytes=%d", tc.exact, tc.exact-1, len(ctx.Operation))
		}
	}
	values := strings.TrimSuffix(strings.Repeat("7,", 50), ",")
	r := toolFrame(a.credentials, `"name":"ingest","arguments":{"values":[`+values+`]}`, `{}`, "")
	prepared := toolPrepare(t, r, ctx, nil)
	decoded, err := JsonDecode(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Measure the CURRENT inherited projection only to target its existing limit;
	// this is not an independent recovery/tool artifact known-answer oracle.
	projected := Arr{Str("ingest"), typedProjection(prepared.CastArguments)}
	nodes := toolNodeCount(projected)
	if toolNodeCount(decoded) >= nodes {
		t.Fatal("node-limit case is not isolated to projected input")
	}
	b, err = BoundsNew(map[string]int{"total_nodes": nodes})
	if err != nil {
		t.Fatal(err)
	}
	toolPrepare(t, r, ctx, &b)
	b, err = BoundsNew(map[string]int{"total_nodes": nodes - 1})
	if err != nil {
		t.Fatal(err)
	}
	toolRefuse(t, r, ctx, &b)
	// 1.000... remains a finite integral value: only raw number lexeme length
	// changes, avoiding a magnitude or JSON syntax refusal as the purported guard.
	for _, length := range []int{64, 65} {
		number := "1." + strings.Repeat("0", length-2)
		r := toolFrame(a.credentials, `"name":"ingest","arguments":{"amount":`+number+`}`, `{}`, "")
		if length == 64 {
			toolPrepare(t, r, ctx, nil)
		} else {
			toolRefuse(t, r, ctx, nil)
		}
	}
	for _, members := range []string{
		`"name":"ingest","arguments":{"values":[` + strings.TrimSuffix(strings.Repeat("null,", 257), ",") + `]}`,
		`"name":"ingest","arguments":{"deep":` + strings.Repeat("[", 33) + `0` + strings.Repeat("]", 33) + `}`,
		`"name":"ingest","arguments":{` + toolQuote(strings.Repeat("k", 129)) + `:1}`,
	} {
		toolRefuse(t, toolFrame(a.credentials, members, `{}`, ""), ctx, nil)
	}
}

func TestToolCallPreparedOutputIsRedactedAndNotGenericallyEncoded(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest","arguments":{"value":"received-sensitive-input"}`)
	p := a.receive(t, toolFrame(a.credentials, a.members, `{}`, ""), toolContext())
	for _, format := range []string{"%v", "%+v", "%#v"} {
		printed := fmt.Sprintf(format, p)
		for _, secret := range []string{a.credentials.Grant, a.credentials.Proof, "received-sensitive-input"} {
			if strings.Contains(printed, secret) {
				t.Fatal("prepared inspection leaked raw values")
			}
		}
	}
	if _, err := json.Marshal(p); err == nil {
		t.Fatal("prepared output acquired a generic JSON encoder")
	}
}

func TestToolCallRemainingRawShapeAndSchemaEdges(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	ctx := toolContext()
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	for _, frame := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":null,"name":"ingest"}}`,
	} {
		toolRefuse(t, []byte(frame), ctx, nil)
	}
	for _, pair := range []string{
		`{"grant":"","proof":` + toolQuote(a.credentials.Proof) + `}`,
		`{"grant":` + toolQuote(a.credentials.Grant) + `,"proof":""}`,
		`{"grant":"not-a-compact","proof":` + toolQuote(a.credentials.Proof) + `}`,
		`{"grant":` + toolQuote(a.credentials.Grant) + `,"proof":"not-a-compact"}`,
	} {
		realPair := `{"grant":` + toolQuote(a.credentials.Grant) + `,"proof":` + toolQuote(a.credentials.Proof) + `}`
		toolRefuse(t, bytes.Replace(raw, []byte(realPair), []byte(pair), 1), ctx, nil)
	}
	// Recursive JSONValue preserves schema integer semantics: 1.0 is an integer
	// value here, despite the distinct ruled lexical/type restriction on RPC IDs.
	for _, caps := range []string{`{"extensions":{"com.example/settings":{"integer":1.0}}}`, `{"extensions":{"com.example/settings":{"array":[{"value":true}]}}}`} {
		toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	}
	for _, caps := range []string{`{"extensions":{"com.example/settings":{"array":[null]}}}`, `{"extensions":{"com.example/settings":{"array":[1.5]}}}`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	}
	toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"action":"accept","content":{"integer":1.0}}}`, `{}`, ""), ctx, nil)
	// Empty metadata name after a valid prefix is explicitly allowed by MetaObject.
	ctx.TransitMetadataKeys = []string{"com.example/"}
	toolPrepare(t, toolFrame(a.credentials, a.members, `{}`, `,"com.example/":"trace"`), ctx, nil)
}

// Independent raw/artifact/digest/tagged values are checked by
// TestToolCallCertifiedCorpus. The existing mutation overlay also observes
// actual JCS entries and artifact SHA-256 initialization before refusals.

// Additional primary-schema guard cases. These are authored calls to the real
// Prepare/sign/verify substrate, not an alternate validator or canned peer.
func TestToolCallPrintableSpaceOperations(t *testing.T) {
	for _, operation := range []string{"bad operation", " leading", "trailing ", " "} {
		ctx := toolContext()
		ctx.Operation = operation
		members := `"name":` + toolQuote(operation) + `,"arguments":{"amount":3}`
		a := toolArrivalForOperation(t, members, operation)
		p := a.receive(t, toolFrame(a.credentials, members, `{}`, ""), ctx)
		if p.Operation != operation {
			t.Fatal("operation space rewritten")
		}
	}
	a := toolArrivalFor(t, `"name":"ingest"`)
	for _, operation := range []string{"", "bad\toperation", "é"} {
		ctx := toolContext()
		ctx.Operation = operation
		toolRefuse(t, toolFrame(a.credentials, `"name":`+toolQuote(operation), `{}`, ""), ctx, nil)
	}
}

func TestToolCallOpenCapabilityTerminalsAndNarrowSettings(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	for _, value := range []string{`null`, `false`, `true`, `1.5`, `"opaque"`, `[null,1.5]`, `{}`} {
		ctx := toolContext()
		ctx.RequiredCapabilities = [][]string{{"custom"}, {"sampling", "custom"}}
		caps := `{"custom":` + value + `,"sampling":{"custom":` + value + `},"roots":{"extension":null},"elicitation":{"extension":1.5}}`
		toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
		toolRefuse(t, toolFrame(a.credentials, a.members, `{"sampling":{"custom":`+value+`}}`, ""), ctx, nil)
	}
	for _, number := range []string{`1.0`, `1e0`, `-0.0`} {
		caps := `{"experimental":{"unprefixed":{"value":[{"nested":` + number + `}]}}}`
		toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), toolContext(), nil)
	}
	for _, value := range []string{`null`, `1.5`, `[null]`, `{"deep":[{"leaf":1.5}]}`} {
		for _, caps := range []string{`{"sampling":{"context":{"value":` + value + `}}}`, `{"sampling":{"tools":{"value":` + value + `}}}`, `{"elicitation":{"form":{"value":` + value + `}}}`, `{"elicitation":{"url":{"value":` + value + `}}}`} {
			toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), toolContext(), nil)
		}
	}
	toolPrepare(t, toolFrame(a.credentials, a.members, `{"extensions":{"io.modelcontextprotocol/oauth-client-credentials":{}}}`, ""), toolContext(), nil)
}

func TestToolCallAnyOfOverlapAndContentSeparation(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	valid := []string{
		`{"not a metadata key":{"roots":[],"action":"accept"}}`,
		`{"x":{"role":"assistant","model":"","content":[],"stopReason":"unlisted-future-reason"}}`,
		`{"x":{"role":"user","model":"","content":{"type":"tool_result","toolUseId":"","content":[]}}}`,
		`{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","structuredContent":1.5,"content":[{"type":"resource","resource":{"uri":"unasserted-uri","text":"x","blob":"unasserted-byte-format"}}]}}}`,
	}
	for _, response := range valid {
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":`+response, `{}`, ""), toolContext(), nil)
	}
	for _, block := range []string{`{"type":"resource_link","name":"x","uri":"x"}`, `{"type":"resource","resource":{"uri":"x","text":"x"}}`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":`+block+`}}`, `{}`, ""), toolContext(), nil)
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[`+block+`]}}}`, `{}`, ""), toolContext(), nil)
	}
	toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[{"type":"tool_use","id":"i","name":"n","input":{}}]}}}`, `{}`, ""), toolContext(), nil)
	// Isolate isError: all required ToolResult fields are present in every case.
	for _, bad := range []string{`3`, `null`, `"false"`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[],"isError":`+bad+`}}}`, `{}`, ""), toolContext(), nil)
	}
	for _, value := range []string{`null`, `1.5`, `{"nested":[null,1.5]}`} {
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_use","id":"i","name":"n","input":{"value":`+value+`}}}}`, `{}`, ""), toolContext(), nil)
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[],"structuredContent":`+value+`}}}`, `{}`, ""), toolContext(), nil)
	}
	for _, value := range []string{`{}`, `["a",1]`, `null`, `1.5`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"action":"accept","content":{"value":`+value+`}}}`, `{}`, ""), toolContext(), nil)
	}
	for _, value := range []string{`[]`, `["","é"]`, `1.0`, `1e0`, `-0.0`} {
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"action":"accept","content":{"value":`+value+`}}}`, `{}`, ""), toolContext(), nil)
	}
}

func TestToolCallMetadataPrefixAndForbiddenTransitMatrix(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	for _, key := range []string{"com.example.mcp/trace", "mcp.example/trace", "modelcontextprotocol.example/trace", "com.mcpish/trace", "mcp/trace", "com.ex-ample2/a-b_c.d9", "com.example/", "trace", "a/b", "com.example2/x", "io.bounded-authority-tools/trace"} {
		ctx := toolContext()
		ctx.TransitMetadataKeys = []string{key}
		base := toolPrepare(t, raw, ctx, nil)
		changed := toolPrepare(t, toolFrame(a.credentials, a.members, `{}`, `,`+toolQuote(key)+`:null`), ctx, nil)
		if !bytes.Equal(base.Artifact, changed.Artifact) || base.ArtifactDigest != changed.ArtifactDigest {
			t.Fatal("transit value changed covered input")
		}
		toolCheckProjection(t, changed)
	}
	for _, key := range []string{"dev.mcp/trace", "org.modelcontextprotocol.api/trace", "com.mcp.tools/trace", "io.modelcontextprotocol/trace", "1bad.example/x", "com.1example/x", "com.-bad/x", "com.bad-/x", "com..example/x", ".com/x", "com./x", "com.example/_x", "com.example/x_", "com.example/.x", "com.example/x.", "com.example/-x", "com.example/x-", "com.example/a/b", "com.éxample/trace", "éxample.com/trace", "com.example２/trace", "io.bounded-authority/trace", "name", "arguments", "projection", "format", "artifact_format", "authority", "skip-check"} {
		ctx := toolContext()
		ctx.TransitMetadataKeys = []string{key}
		toolRefuse(t, raw, ctx, nil)
		toolRefuse(t, toolFrame(a.credentials, a.members, `{}`, `,`+toolQuote(key)+`:true`), ctx, nil)
	}
}

func TestToolCallIntegerSlotsAndPriority(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	for _, value := range []string{`0`, `1`, `-1`, `1.0`, `1e0`, `-0.0`} {
		toolPrepare(t, toolFrame(a.credentials, a.members, `{}`, `,"progressToken":`+value), toolContext(), nil)
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[{"type":"resource_link","name":"","uri":"unasserted","size":`+value+`}]}}}`, `{}`, ""), toolContext(), nil)
	}
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	for _, value := range []string{`1.0`, `1e0`, `-0.0`} {
		toolRefuse(t, bytes.Replace(raw, []byte(`"id":"request"`), []byte(`"id":`+value), 1), toolContext(), nil)
	}
	for _, value := range []string{`1.5`, `true`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"tool_result","toolUseId":"i","content":[{"type":"resource_link","name":"n","uri":"x","size":`+value+`}]}}}`, `{}`, ""), toolContext(), nil)
	}
	for _, value := range []string{`0`, `1`, `0.5`} {
		toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"text","text":"","annotations":{"priority":`+value+`}}}}`, `{}`, ""), toolContext(), nil)
	}
	for _, value := range []string{`-0.01`, `1.01`, `true`, `"0.5"`, `null`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"text","text":"","annotations":{"priority":`+value+`}}}}`, `{}`, ""), toolContext(), nil)
	}
}

// Field guard inputs are actual pinned schema objects. Each valid object is
// signed/prepared/verified first; deleting required fields or changing one known
// present field to null then reaches Prepare's real schema validation.
func TestToolCallAllReachableObjectFieldGuards(t *testing.T) {
	sampling := func(subject string) string {
		return `"name":"ingest","inputResponses":{"r":{"role":"assistant","model":"m","content":` + subject + `}}`
	}
	resultBlock := func(subject string) string {
		return sampling(`{"type":"tool_result","toolUseId":"i","content":[` + subject + `]}`)
	}
	rows := []struct {
		name, subject      string
		required, optional []string
		wrap               func(string) string
		clientInfo         bool
	}{
		{"CreateMessageResult", `{"role":"assistant","model":"m","content":{"type":"text","text":"x"},"_meta":{},"stopReason":"open"}`, []string{"role", "model", "content"}, []string{"_meta", "stopReason"}, func(s string) string { return `"name":"ingest","inputResponses":{"r":` + s + `}` }, false},
		{"ListRootsResult", `{"roots":[]}`, []string{"roots"}, nil, func(s string) string { return `"name":"ingest","inputResponses":{"r":` + s + `}` }, false},
		{"ElicitResult", `{"action":"accept","content":{}}`, []string{"action"}, []string{"content"}, func(s string) string { return `"name":"ingest","inputResponses":{"r":` + s + `}` }, false},
		{"Implementation", `{"name":"","version":"","description":"","title":"","icons":[],"websiteUrl":"unasserted-uri"}`, []string{"name", "version"}, []string{"description", "title", "icons", "websiteUrl"}, nil, true},
		{"Icon", `{"src":"unasserted-uri","mimeType":"","sizes":["not-WxH"],"theme":"light"}`, []string{"src"}, []string{"mimeType", "sizes", "theme"}, func(s string) string {
			return `,"io.modelcontextprotocol/clientInfo":{"name":"","version":"","icons":[` + s + `]}`
		}, true},
		{"TextContent", `{"type":"text","text":"","_meta":{},"annotations":{}}`, []string{"type", "text"}, []string{"_meta", "annotations"}, sampling, false},
		{"ImageContent", `{"type":"image","data":"unasserted-byte-format","mimeType":"","_meta":{},"annotations":{}}`, []string{"type", "data", "mimeType"}, []string{"_meta", "annotations"}, sampling, false},
		{"AudioContent", `{"type":"audio","data":"unasserted-byte-format","mimeType":"","_meta":{},"annotations":{}}`, []string{"type", "data", "mimeType"}, []string{"_meta", "annotations"}, sampling, false},
		{"ToolUseContent", `{"type":"tool_use","id":"","name":"","input":{},"_meta":{}}`, []string{"type", "id", "name", "input"}, []string{"_meta"}, sampling, false},
		{"ToolResultContent", `{"type":"tool_result","toolUseId":"","content":[],"isError":false,"_meta":{}}`, []string{"type", "toolUseId", "content"}, []string{"isError", "_meta"}, sampling, false},
		{"Root", `{"uri":"file://","name":"","_meta":{}}`, []string{"uri"}, []string{"name", "_meta"}, func(s string) string { return `"name":"ingest","inputResponses":{"r":{"roots":[` + s + `]}}` }, false},
		{"Annotations", `{"audience":[],"lastModified":"not-an-asserted-date","priority":0.5}`, nil, []string{"audience", "lastModified", "priority"}, func(s string) string { return sampling(`{"type":"text","text":"","annotations":` + s + `}`) }, false},
		{"ResourceLink", `{"type":"resource_link","name":"","uri":"unasserted-uri","description":"","title":"","icons":[],"mimeType":"","size":1,"_meta":{},"annotations":{}}`, []string{"type", "name", "uri"}, []string{"description", "title", "icons", "mimeType", "size", "_meta", "annotations"}, resultBlock, false},
		{"EmbeddedResource", `{"type":"resource","resource":{"uri":"x","text":""},"_meta":{},"annotations":{}}`, []string{"type", "resource"}, []string{"_meta", "annotations"}, resultBlock, false},
		{"TextResourceContents", `{"uri":"unasserted-uri","text":"","mimeType":"","_meta":{}}`, []string{"uri", "text"}, []string{"mimeType", "_meta"}, func(s string) string { return resultBlock(`{"type":"resource","resource":` + s + `}`) }, false},
		{"BlobResourceContents", `{"uri":"unasserted-uri","blob":"unasserted-byte-format","mimeType":"","_meta":{}}`, []string{"uri", "blob"}, []string{"mimeType", "_meta"}, func(s string) string { return resultBlock(`{"type":"resource","resource":` + s + `}`) }, false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			value, err := JsonDecode([]byte(row.subject), nil)
			if err != nil {
				t.Fatal(err)
			}
			object, ok := value.(Obj)
			if !ok {
				t.Fatal("subject must be an object")
			}
			prepareRaw := func(subject string) []byte {
				if row.clientInfo {
					extra := `,"io.modelcontextprotocol/clientInfo":` + subject
					if row.wrap != nil {
						extra = row.wrap(subject)
					}
					a := toolArrivalFor(t, `"name":"ingest"`)
					raw := toolFrame(a.credentials, a.members, `{}`, extra)
					a.receive(t, raw, toolContext())
					return raw
				}
				a := toolArrivalFor(t, row.wrap(subject))
				raw := toolFrame(a.credentials, a.members, `{}`, "")
				a.receive(t, raw, toolContext())
				return raw
			}
			// The original subjects reach Prepare and real verification through the
			// ordinary fixture path above. Open extras remain data, including null/float.
			raw := prepareRaw(row.subject)
			toolPrepare(t, raw, toolContext(), nil)
			extra := append(append(Obj{}, object...), Member{Key: "openExtra", Val: Null{}}, Member{Key: "openFraction", Val: Float(1.5)})
			encoded, err := JcsEncode(extra, nil)
			if err != nil {
				t.Fatal(err)
			}
			toolPrepare(t, prepareRaw(string(encoded)), toolContext(), nil)
			for _, key := range row.required {
				changed := Obj{}
				for _, m := range object {
					if m.Key != key {
						changed = append(changed, m)
					}
				}
				encoded, err := JcsEncode(changed, nil)
				if err != nil {
					t.Fatal(err)
				}
				// Generate credentials for the valid baseline. The invalid subject must
				// reach Prepare directly; do not try to sign an invalid construction first.
				a := toolArrivalFor(t, `"name":"ingest"`)
				members := `"name":"ingest"`
				meta := ""
				if row.clientInfo {
					meta = `,"io.modelcontextprotocol/clientInfo":` + string(encoded)
					if row.wrap != nil {
						meta = row.wrap(string(encoded))
					}
				} else {
					members = row.wrap(string(encoded))
				}
				toolRefuse(t, toolFrame(a.credentials, members, `{}`, meta), toolContext(), nil)
			}
			for _, key := range append(append([]string{}, row.required...), row.optional...) {
				changed := append(Obj{}, object...)
				for i, m := range changed {
					if m.Key == key {
						changed[i].Val = Null{}
					}
				}
				encoded, err := JcsEncode(changed, nil)
				if err != nil {
					t.Fatal(err)
				}
				a := toolArrivalFor(t, `"name":"ingest"`)
				members := `"name":"ingest"`
				meta := ""
				if row.clientInfo {
					meta = `,"io.modelcontextprotocol/clientInfo":` + string(encoded)
					if row.wrap != nil {
						meta = row.wrap(string(encoded))
					}
				} else {
					members = row.wrap(string(encoded))
				}
				toolRefuse(t, toolFrame(a.credentials, members, `{}`, meta), toolContext(), nil)
			}
		})
	}
}

func TestToolCallRecursiveSettingsBoundsAndMetadataScope(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	ctx := toolContext()
	caps := `{"extensions":{"com.example/settings":{"tree":[[{"leaf":[1.0,true,"é"]}]]}}}`
	raw := toolFrame(a.credentials, a.members, caps, "")
	decoded, err := JsonDecode(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	var deepest func(Value, int) int
	deepest = func(v Value, depth int) int {
		maximum := depth
		switch x := v.(type) {
		case Obj:
			for _, m := range x {
				if _, ok := m.Val.(Obj); ok {
					if n := deepest(m.Val, depth+1); n > maximum {
						maximum = n
					}
				} else if _, ok := m.Val.(Arr); ok {
					if n := deepest(m.Val, depth+1); n > maximum {
						maximum = n
					}
				}
			}
		case Arr:
			for _, item := range x {
				if _, ok := item.(Obj); ok {
					if n := deepest(item, depth+1); n > maximum {
						maximum = n
					}
				} else if _, ok := item.(Arr); ok {
					if n := deepest(item, depth+1); n > maximum {
						maximum = n
					}
				}
			}
		}
		return maximum
	}
	depth := deepest(decoded, 1)
	if depth <= 4 {
		t.Fatal("settings case must exceed the empty typed request depth")
	}
	b, err := BoundsNew(map[string]int{"depth": depth})
	if err != nil {
		t.Fatal(err)
	}
	toolPrepare(t, raw, ctx, &b)
	b, err = BoundsNew(map[string]int{"depth": depth - 1})
	if err != nil {
		t.Fatal(err)
	}
	toolRefuse(t, raw, ctx, &b)
	for _, bad := range []string{`null`, `1.5`, `[null]`, `[[{"leaf":1.5}]]`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, `{"extensions":{"com.example/settings":{"tree":`+bad+`}}}`, ""), ctx, nil)
	}
	caps = `{"experimental":{"plain":{"tree":[1,2,3,4,5]}}}`
	raw = toolFrame(a.credentials, a.members, caps, "")
	b, err = BoundsNew(map[string]int{"array_items": 5})
	if err != nil {
		t.Fatal(err)
	}
	toolPrepare(t, raw, ctx, &b)
	b, err = BoundsNew(map[string]int{"array_items": 4})
	if err != nil {
		t.Fatal(err)
	}
	toolRefuse(t, raw, ctx, &b)
	// A known schema _meta has MetaObject keys; ordinary nested argument data
	// does not acquire that grammar merely because the tool names a key _meta.
	members := `"name":"ingest","arguments":{"_meta":{"_bad":"signed tool data","key with spaces":true}}`
	x := toolArrivalFor(t, members)
	x.receive(t, toolFrame(x.credentials, members, `{}`, ""), ctx)
	toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"text","text":"x","_meta":{"_bad":null}}}}`, `{}`, ""), ctx, nil)
	toolPrepare(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":{"x":{"role":"assistant","model":"m","content":{"type":"text","text":"x","_meta":{"com.example/":null,"plain":1.5}}}}`, `{}`, ""), ctx, nil)
}

func TestToolCallClosedMemberKinds(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	ctx := toolContext()
	raw := toolFrame(a.credentials, a.members, `{}`, "")
	for _, field := range []string{"jsonrpc", "method"} {
		for _, value := range []string{`null`, `true`, `1`, `[]`, `{}`} {
			old := `"` + field + `":"2.0"`
			if field == "method" {
				old = `"method":"tools/call"`
			}
			toolRefuse(t, bytes.Replace(raw, []byte(old), []byte(`"`+field+`":`+value), 1), ctx, nil)
		}
	}
	for _, value := range []string{`null`, `false`, `1`, `"text"`, `[]`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","arguments":`+value, `{}`, ""), ctx, nil)
	}
	for _, value := range []string{`null`, `false`, `1`, `[]`, `{}`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","requestState":`+value, `{}`, ""), ctx, nil)
	}
	for _, value := range []string{`null`, `false`, `1`, `"text"`, `[]`} {
		toolRefuse(t, toolFrame(a.credentials, `"name":"ingest","inputResponses":`+value, `{}`, ""), ctx, nil)
	}
	for _, value := range []string{`null`, `false`, `1`, `"text"`, `[]`} {
		toolRefuse(t, toolFrame(a.credentials, a.members, value, ""), ctx, nil)
	}
}

func TestToolCallIsolatedContextPathAndTransitBounds(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	ctx := toolContext()
	caps := `{"":null,"custom":null,"sampling":{"":{}},"é":null}`
	for _, paths := range [][][]string{{{}}} {
		x := ctx
		x.RequiredCapabilities = paths
		toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), x, nil)
	}
	for _, path := range [][]string{{""}, {"sampling", ""}} {
		x := ctx
		x.RequiredCapabilities = [][]string{path}
		a.receive(t, toolFrame(a.credentials, a.members, caps, ""), x)
	}

	ctx.RequiredCapabilities = [][]string{{"é"}}
	toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	key := strings.Repeat("k", 128)
	ctx.RequiredCapabilities = [][]string{{key}}
	toolPrepare(t, toolFrame(a.credentials, a.members, `{`+toolQuote(key)+`:null}`, ""), ctx, nil)
	ctx = toolContext()
	b, err := BoundsNew(map[string]int{"array_items": 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx.RequiredCapabilities = [][]string{{"custom"}, {"custom"}}
	toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, &b)
	ctx.RequiredCapabilities = append(ctx.RequiredCapabilities, []string{"custom"})
	toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, &b)
	ctx = toolContext()
	for i := 0; i < 256; i++ {
		ctx.RequiredCapabilities = append(ctx.RequiredCapabilities, []string{"custom"})
	}
	toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	ctx.RequiredCapabilities = append(ctx.RequiredCapabilities, []string{"custom"})
	toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	ctx = toolContext()
	ctx.TransitMetadataKeys = []string{"com.example/one", "com.example/two"}
	toolPrepare(t, toolFrame(a.credentials, a.members, caps, ""), ctx, &b)
	ctx.TransitMetadataKeys = append(ctx.TransitMetadataKeys, "com.example/three")
	toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, &b)
	for _, key := range []string{"com.b@d/x", "com.example/a@b"} {
		ctx = toolContext()
		ctx.TransitMetadataKeys = []string{key}
		toolRefuse(t, toolFrame(a.credentials, a.members, caps, ""), ctx, nil)
	}
}

// Empty JSON object keys are valid capability path segments. The list of
// segments is nonempty; lookup still requires every configured key to exist.
func TestToolCallEmptyCapabilityKeys(t *testing.T) {
	a := toolArrivalFor(t, `"name":"ingest"`)
	for _, tc := range []struct {
		path []string
		caps string
	}{
		{[]string{""}, `{"":true}`},
		{[]string{"sampling", ""}, `{"sampling":{"":true}}`},
	} {
		context := toolContext()
		context.RequiredCapabilities = [][]string{tc.path}
		prepared := a.receive(t, toolFrame(a.credentials, a.members, tc.caps, ""), context)
		if prepared.Verification != DecodeVerificationNotEvaluated {
			t.Fatal("preparation marker")
		}
	}
	context := toolContext()
	context.RequiredCapabilities = [][]string{{""}}
	toolRefuse(t, toolFrame(a.credentials, a.members, `{}`, ""), context, nil)
	context.RequiredCapabilities = [][]string{{"sampling", ""}}
	toolRefuse(t, toolFrame(a.credentials, a.members, `{"sampling":{}}`, ""), context, nil)
	context.RequiredCapabilities = [][]string{{}}
	toolRefuse(t, toolFrame(a.credentials, a.members, `{"":true}`, ""), context, nil)
}

// Tool-call source-order observation is supplied by the existing mutation overlay.

func TestToolCallReservedNamespaceCaseInsensitive(t *testing.T) {
	c, _, _, _, _ := artifactFixture(t)
	for _, key := range []string{"com.example.mcp/trace", "io.mcpx/trace", "io.modelcontextprotocolx/trace", "io.bounded-authorityx/trace"} {
		ctx := toolContext()
		ctx.TransitMetadataKeys = []string{key}
		toolPrepare(t, toolFrame(c, `"name":"ingest"`, `{}`, ","+toolQuote(key)+`:true`), ctx, nil)
	}
	for _, key := range []string{"io.mcp/trace", "io.MCP/trace", "IO.McP/trace", "dev.McP.api/trace", "io.modelcontextprotocol/trace", "io.ModelContextProtocol/trace", "org.MODELCONTEXTPROTOCOL.api/trace", "io.bounded-authority/trace", "IO.bounded-authority/trace", "Io.BOUNDED-AUTHORITY/trace"} {
		t.Run(key, func(t *testing.T) {
			ctx := toolContext()
			ctx.TransitMetadataKeys = []string{key}
			toolRefuse(t, toolFrame(c, `"name":"ingest"`, `{}`, ","+toolQuote(key)+`:true`), ctx, nil)
		})
	}
}
