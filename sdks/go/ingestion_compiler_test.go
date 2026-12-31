// Compiler outcomes are observed from real Go external-package clients.
package verifier

import "testing"

func TestIngestionCompilerBoundary(t *testing.T) {
	run := compilerBoundary(t, "ingestion")
	run("positive", `var _ func(v.ArtifactFacts,v.IngestionRecord,*v.Bounds)([32]byte,error)=v.IngestionReferenceDigest
var _=v.ArtifactDigest
var _ v.Retention=v.RetainedBytesDigest{}
var _ v.Retention=v.RetainedPointer{}
var _=v.IngestionRecord{RecordID:"record"}
var _=v.RetainedPointer{Location:"object"}
type embedded struct{v.RetainedBytesDigest}
var _ v.Retention=embedded{}
`, "")
	for _, tc := range []struct{ name, body, diagnostic string }{
		{"record-extra", `var _=v.IngestionRecord{Extra:true}`, "unknown field Extra"},
		{"pointer-extra", `var _=v.RetainedPointer{Extra:true}`, "unknown field Extra"},
		{"bytes-extra", `var _=v.RetainedBytesDigest{Extra:true}`, "unknown field Extra"},
		{"digest31", `var _=v.RetainedBytesDigest{Digest:[31]byte{}}`, "cannot use"},
		{"digest33", `var _=v.RetainedBytesDigest{Digest:[33]byte{}}`, "cannot use"},
		{"digest-slice", `var _=v.RetainedBytesDigest{Digest:[]byte{1}}`, "cannot use"},
		{"record-time-float", `var _=v.IngestionRecord{EvaluationTime:float64(1.0)}`, "cannot use"},
		{"record-time-bool", `var _=v.IngestionRecord{EvaluationTime:true}`, "cannot use"},
		{"record-time-high", `var _=v.IngestionRecord{EvaluationTime:9223372036854775808}`, "overflows"},
		{"record-time-low", `var _=v.IngestionRecord{EvaluationTime:-9223372036854775809}`, "overflows"},
		{"record-id-type", `var _=v.IngestionRecord{RecordID:int64(1)}`, "cannot use"},
		{"pointer-location-type", `var _=v.RetainedPointer{Location:int64(1)}`, "cannot use"},
		{"pointer-generation-type", `var _=v.RetainedPointer{Generation:true}`, "cannot use"},
		{"foreign-retention", `type foreign struct{}
func(foreign)isArtifactRetention(){}
var _ v.Retention=foreign{}`, "does not implement"},
		{"unknown-retention", `var _ v.Retention="unknown"`, "does not implement"},
		{"facts-float-time", `var _=v.ArtifactFacts{IssuedAt:float64(1.0)}`, "cannot use"},
		{"facts-wrong-array", `var _=v.ArtifactFacts{GrantHash:[31]byte{}}`, "cannot use"},
		{"arity", `var _=v.IngestionRecord{"record",int64(1)}`, "too few values"},
		{"pointer-arity", `var _=v.RetainedPointer{"object"}`, "too few values"},
		{"bytes-arity", `var _=v.RetainedBytesDigest{[32]byte{},[32]byte{}}`, "too many values"},
	} {
		run(tc.name, tc.body, tc.diagnostic)
	}
	run("facts-extra", `var _=v.ArtifactFacts{Extra:true}`, "unknown field Extra")
	run("facts-arity", "var _ = "+rcLiteral("ArtifactFacts", "ArtifactFormat", true), "too few values in struct literal")
	for _, tc := range ingestionCorpusCompilerControls {
		run("corpus-"+tc.name, tc.body, tc.diagnostic)
	}
	// Positive keyed omissions are legal full native values, not absent-field API
	// denials. Embedded variants likewise compile; TestIngestionClosedTypes calls
	// the actual API to prove nil/pointer/embedded retention refusal separately.
}

var ingestionCorpusCompilerControls = []struct{ name, body, diagnostic string }{
	{"raw-pointer-location-bytes", "func check(){r:=v.RetainedPointer{};r.Location=[]byte{0xff};_ = r}", "cannot use"},
	{"wrong-facts-type-105", "func check(){_,_=v.IngestionReferenceDigest(nil,v.IngestionRecord{},nil)}", "cannot use"},
	{"wrong-facts-type-106", "func check(){_,_=v.IngestionReferenceDigest([]any{},v.IngestionRecord{},nil)}", "cannot use"},
	{"wrong-facts-type-108", "func check(){_,_=v.IngestionReferenceDigest(int64(7),v.IngestionRecord{},nil)}", "cannot use"},
	{"wrong-facts-type-109", "func check(){_,_=v.IngestionReferenceDigest(\"facts\",v.IngestionRecord{},nil)}", "cannot use"},
	{"invalid-fact-version-112", "func check(){f:=v.ArtifactFacts{};f.Version=float64(2.0);_ = f}", "cannot use"},
	{"invalid-fact-version-113", "func check(){f:=v.ArtifactFacts{};f.Version=true;_ = f}", "cannot use"},
	{"invalid-fact-authorization-114", "func check(){f:=v.ArtifactFacts{};f.Authorization=\"allowed\";_ = f}", "cannot use"},
	{"invalid-fact-authorization-115", "func check(){f:=v.ArtifactFacts{};f.Authorization=nil;_ = f}", "cannot use"},
	{"invalid-fact-issued_at-116", "func check(){f:=v.ArtifactFacts{};f.IssuedAt=true;_ = f}", "cannot use"},
	{"invalid-fact-not_before-117", "func check(){f:=v.ArtifactFacts{};f.NotBefore=float64(1.5);_ = f}", "cannot use"},
	{"invalid-fact-expires_at-118", "func check(){f:=v.ArtifactFacts{};f.ExpiresAt=\"2000\";_ = f}", "cannot use"},
	{"invalid-fact-proof_issued_at-119", "func check(){f:=v.ArtifactFacts{};f.ProofIssuedAt=true;_ = f}", "cannot use"},
	{"invalid-fact-proof_issued_at-120", "func check(){f:=v.ArtifactFacts{};f.ProofIssuedAt=float64(1.0);_ = f}", "cannot use"},
	{"invalid-width-artifact_digest-0", "func check(){f:=v.ArtifactFacts{};f.ArtifactDigest=[0]byte{};_ = f}", "cannot use"},
	{"invalid-width-artifact_digest-31", "func check(){f:=v.ArtifactFacts{};f.ArtifactDigest=[31]byte{};_ = f}", "cannot use"},
	{"invalid-width-artifact_digest-33", "func check(){f:=v.ArtifactFacts{};f.ArtifactDigest=[33]byte{};_ = f}", "cannot use"},
	{"invalid-digest-type-artifact_digest-132", "func check(){f:=v.ArtifactFacts{};f.ArtifactDigest=nil;_ = f}", "cannot use"},
	{"invalid-digest-type-artifact_digest-133", "func check(){f:=v.ArtifactFacts{};f.ArtifactDigest=int64(7);_ = f}", "cannot use"},
	{"invalid-width-grant_hash-0", "func check(){f:=v.ArtifactFacts{};f.GrantHash=[0]byte{};_ = f}", "cannot use"},
	{"invalid-width-grant_hash-31", "func check(){f:=v.ArtifactFacts{};f.GrantHash=[31]byte{};_ = f}", "cannot use"},
	{"invalid-width-grant_hash-33", "func check(){f:=v.ArtifactFacts{};f.GrantHash=[33]byte{};_ = f}", "cannot use"},
	{"invalid-digest-type-grant_hash-137", "func check(){f:=v.ArtifactFacts{};f.GrantHash=nil;_ = f}", "cannot use"},
	{"invalid-digest-type-grant_hash-138", "func check(){f:=v.ArtifactFacts{};f.GrantHash=int64(7);_ = f}", "cannot use"},
	{"invalid-width-holder_thumbprint-0", "func check(){f:=v.ArtifactFacts{};f.HolderThumbprint=[0]byte{};_ = f}", "cannot use"},
	{"invalid-width-holder_thumbprint-31", "func check(){f:=v.ArtifactFacts{};f.HolderThumbprint=[31]byte{};_ = f}", "cannot use"},
	{"invalid-width-holder_thumbprint-33", "func check(){f:=v.ArtifactFacts{};f.HolderThumbprint=[33]byte{};_ = f}", "cannot use"},
	{"invalid-digest-type-holder_thumbprint-142", "func check(){f:=v.ArtifactFacts{};f.HolderThumbprint=nil;_ = f}", "cannot use"},
	{"invalid-digest-type-holder_thumbprint-143", "func check(){f:=v.ArtifactFacts{};f.HolderThumbprint=int64(7);_ = f}", "cannot use"},
	{"invalid-width-issuer_key_fingerprint-0", "func check(){f:=v.ArtifactFacts{};f.IssuerKeyFingerprint=[0]byte{};_ = f}", "cannot use"},
	{"invalid-width-issuer_key_fingerprint-31", "func check(){f:=v.ArtifactFacts{};f.IssuerKeyFingerprint=[31]byte{};_ = f}", "cannot use"},
	{"invalid-width-issuer_key_fingerprint-33", "func check(){f:=v.ArtifactFacts{};f.IssuerKeyFingerprint=[33]byte{};_ = f}", "cannot use"},
	{"invalid-digest-type-issuer_key_fingerprint-147", "func check(){f:=v.ArtifactFacts{};f.IssuerKeyFingerprint=nil;_ = f}", "cannot use"},
	{"invalid-digest-type-issuer_key_fingerprint-148", "func check(){f:=v.ArtifactFacts{};f.IssuerKeyFingerprint=int64(7);_ = f}", "cannot use"},
	{"invalid-width-request_hash-0", "func check(){f:=v.ArtifactFacts{};f.RequestHash=[0]byte{};_ = f}", "cannot use"},
	{"invalid-width-request_hash-31", "func check(){f:=v.ArtifactFacts{};f.RequestHash=[31]byte{};_ = f}", "cannot use"},
	{"invalid-width-request_hash-33", "func check(){f:=v.ArtifactFacts{};f.RequestHash=[33]byte{};_ = f}", "cannot use"},
	{"invalid-digest-type-request_hash-152", "func check(){f:=v.ArtifactFacts{};f.RequestHash=nil;_ = f}", "cannot use"},
	{"invalid-digest-type-request_hash-153", "func check(){f:=v.ArtifactFacts{};f.RequestHash=int64(7);_ = f}", "cannot use"},
	{"invalid-issuer-type", "func check(){f:=v.ArtifactFacts{};f.Issuer=int64(7);_ = f}", "cannot use"},
	{"invalid-grant_id-type", "func check(){f:=v.ArtifactFacts{};f.GrantID=int64(7);_ = f}", "cannot use"},
	{"invalid-matched_audience-type", "func check(){f:=v.ArtifactFacts{};f.MatchedAudience=int64(7);_ = f}", "cannot use"},
	{"invalid-proof_id-type", "func check(){f:=v.ArtifactFacts{};f.ProofID=int64(7);_ = f}", "cannot use"},
	{"wrong-record-type-194", "func check(){_,_=v.IngestionReferenceDigest(v.ArtifactFacts{},nil,nil)}", "cannot use"},
	{"wrong-record-type-195", "func check(){_,_=v.IngestionReferenceDigest(v.ArtifactFacts{},[]any{},nil)}", "cannot use"},
	{"wrong-record-type-196", "func check(){_,_=v.IngestionReferenceDigest(v.ArtifactFacts{},int64(7),nil)}", "cannot use"},
	{"wrong-record-type-197", "func check(){_,_=v.IngestionReferenceDigest(v.ArtifactFacts{},\"record\",nil)}", "cannot use"},
	{"invalid-record-id-202", "func check(){r:=v.IngestionRecord{};r.RecordID=int64(7);_ = r}", "cannot use"},
	{"invalid-record-id-203", "func check(){r:=v.IngestionRecord{};r.RecordID=nil;_ = r}", "cannot use"},
	{"invalid-evaluation-204", "func check(){r:=v.IngestionRecord{};r.EvaluationTime=true;_ = r}", "cannot use"},
	{"invalid-evaluation-205", "func check(){r:=v.IngestionRecord{};r.EvaluationTime=float64(1.0);_ = r}", "cannot use"},
	{"invalid-evaluation-206", "func check(){r:=v.IngestionRecord{};r.EvaluationTime=\"1000\";_ = r}", "cannot use"},
	{"invalid-evaluation-207", "func check(){r:=v.IngestionRecord{};r.EvaluationTime=nil;_ = r}", "cannot use"},
	{"closed-retention-214", "func check(){r:=v.IngestionRecord{};r.Retention=[]any{};_ = r}", "does not implement"},
	{"closed-retention-215", "func check(){r:=v.IngestionRecord{};r.Retention=\"pointer\";_ = r}", "does not implement"},
	{"closed-retention-216", "type foreign struct{}\nfunc(foreign)isArtifactRetention(){}\nvar _ v.Retention=foreign{}", "does not implement"},
	{"closed-retention-217", "type foreign struct{}\nfunc(foreign)isArtifactRetention(){}\nvar _ v.Retention=foreign{}", "does not implement"},
	{"invalid-retained-digest-0", "var _=v.RetainedBytesDigest{Digest:[0]byte{}}", "cannot use"},
	{"invalid-retained-digest-31", "var _=v.RetainedBytesDigest{Digest:[31]byte{}}", "cannot use"},
	{"invalid-retained-digest-33", "var _=v.RetainedBytesDigest{Digest:[33]byte{}}", "cannot use"},
	{"invalid-retained-digest-type-227", "func check(){r:=v.RetainedBytesDigest{};r.Digest=nil;_ = r}", "cannot use"},
	{"invalid-retained-digest-type-228", "func check(){r:=v.RetainedBytesDigest{};r.Digest=int64(7);_ = r}", "cannot use"},
	{"invalid-pointer-location-type", "func check(){r:=v.RetainedPointer{};r.Location=int64(7);_ = r}", "cannot use"},
	{"invalid-pointer-location-null", "func check(){r:=v.RetainedPointer{};r.Location=nil;_ = r}", "cannot use"},
	{"invalid-pointer-generation-type", "func check(){r:=v.RetainedPointer{};r.Generation=int64(7);_ = r}", "cannot use"},
	{"invalid-pointer-generation-null", "func check(){r:=v.RetainedPointer{};r.Generation=nil;_ = r}", "cannot use"},
	{"invalid-bounds-245", "func check(){_,_=v.BoundsNew(map[string]int{\"retention_location_bytes\":true})}", "cannot use"},
	{"invalid-bounds-253", "func check(){_,_=v.BoundsNew(map[string]int{\"retention_location_bytes\":true})}", "cannot use"},
}
