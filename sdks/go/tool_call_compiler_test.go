package verifier

import "testing"

func TestToolCallCompilerBoundary(t *testing.T) {
	run := compilerBoundary(t, "tool-call")
	run("positive", `var _ func([]byte,v.ToolCallContext,*v.Bounds)(v.PreparedToolCall,error)=v.PrepareToolCall
var _=v.ToolCallContext{ArtifactFormat:"io.bounded-authority/mcp-tool-call",Operation:"query",RequiredCapabilities:[][]string{{"custom"}},TransitMetadataKeys:[]string{"trace"}}
var _=v.PreparedToolCall{Artifact:[]byte{},ArtifactDigest:[32]byte{},ArtifactFormat:"format",Operation:"query",CastArguments:v.Obj{},Credentials:v.Credentials{},DispatchParameters:v.Obj{},Verification:v.DecodeVerificationNotEvaluated}
`, "")
	for _, tc := range []struct{ name, body, diagnostic string }{
		{"context-extra", `var _=v.ToolCallContext{Override:true}`, "unknown field Override"},
		{"format-type", `var _=v.ToolCallContext{ArtifactFormat:1}`, "cannot use"},
		{"operation-type", `var _=v.ToolCallContext{Operation:true}`, "cannot use"},
		{"capability-paths-type", `var _=v.ToolCallContext{RequiredCapabilities:[]string{"custom"}}`, "cannot use"},
		{"capability-segment-type", `var _=v.ToolCallContext{RequiredCapabilities:[][]string{{1}}}`, "cannot use"},
		{"transit-keys-type", `var _=v.ToolCallContext{TransitMetadataKeys:[]byte{1}}`, "cannot use"},
		{"prepared-authority", `var _=v.PreparedToolCall{Authorization:true}`, "unknown field Authorization"},
		{"prepared-digest-width", `var _=v.PreparedToolCall{ArtifactDigest:[31]byte{}}`, "cannot use"},
		{"prepared-as-credential", `func check(){_,_=v.CheckDetachedArtifactEnvelope(v.PreparedToolCall{},v.ExpectedArtifact{})}`, "cannot use"},
		{"context-pointer", `func check(){_,_=v.PrepareToolCall(nil,&v.ToolCallContext{},nil)}`, "cannot use"},
		{"bounds-value", `func check(){_,_=v.PrepareToolCall(nil,v.ToolCallContext{},v.BoundsMaximum())}`, "cannot use"},
	} {
		run(tc.name, tc.body, tc.diagnostic)
	}
	t.Log("TOOL_CALL_COMPILER positive=1 negative=11; no unrepresentable value counted as an API refusal")
}
