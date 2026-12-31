// The independent corpus is a constructor contract, not credential-verification
// evidence: its carried compact strings are opaque values passed through exactly.
// No original frame is decoded by the harness before public PrepareToolCall.
package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// One index pin; no private-path fallback or optional corpus lane.
const toolCallCorpusIndexPin = "962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5"

type toolCallCorpusFile struct {
	Bytes  int    `json:"bytes"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type toolCallCorpusIndex struct {
	CaseCount          int                  `json:"case_count"`
	Files              []toolCallCorpusFile `json:"files"`
	Format             string               `json:"format"`
	Profile            string               `json:"profile"`
	Revision           string               `json:"revision"`
	SourceSchemaSHA256 string               `json:"source_schema_sha256"`
	ValidCount         int                  `json:"valid_count"`
}
type toolCallCorpusContext struct {
	ArtifactFormat       string     `json:"artifact_format"`
	Operation            string     `json:"operation"`
	RequiredCapabilities [][]string `json:"required_capabilities"`
	TransitMetadataKeys  []string   `json:"transit_metadata_keys"`
}
type toolCallCorpusExpected struct {
	Verdict            string `json:"verdict"`
	Artifact           string `json:"artifact_base64url"`
	Digest             string `json:"artifact_digest_base64url"`
	CastArguments      any    `json:"cast_arguments_typed"`
	DispatchParameters any    `json:"dispatch_parameters_typed"`
	Grant              string `json:"grant"`
	Proof              string `json:"proof"`
	RequestDigest      string `json:"request_digest_base64url"`
}
type toolCallCorpusCase struct {
	ID        string                 `json:"id"`
	Context   toolCallCorpusContext  `json:"context"`
	Bounds    map[string]int         `json:"bounds"`
	RawOffset int                    `json:"raw_offset"`
	RawBytes  int                    `json:"raw_bytes"`
	Expected  toolCallCorpusExpected `json:"expected"`
}
type toolCallCorpusCases struct {
	Cases []toolCallCorpusCase `json:"cases"`
}

// Trusted, hash-pinned fixture metadata is larger than the public wire ceiling.
// Its separate test-only decoder neither preprocesses raw-frames.bin nor changes
// the product JsonDecode limits. UseNumber preserves tagged expected numerics.
func toolCallCorpusMetadata(t *testing.T, raw []byte, target any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		t.Fatalf("certified metadata shape: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		t.Fatal("metadata must contain exactly one JSON value")
	}
}
func toolCallCorpusB64(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != text {
		t.Fatal("expected canonical base64url metadata")
	}
	return raw
}

// Compare explicit independent tags directly, rather than round-tripping them
// through JCS (which could erase the integer/float distinction). Object-key order
// in trusted metadata is irrelevant; exact canonical dispatch order is checked
// separately against the native decode of the exact expected artifact bytes.
func toolCallCorpusTypedEqual(actual Value, expected any) bool {
	tagged, ok := expected.([]any)
	if !ok || len(tagged) == 0 {
		return false
	}
	tag, ok := tagged[0].(string)
	if !ok {
		return false
	}
	if tag == "null" {
		_, ok := actual.(Null)
		return ok && len(tagged) == 1
	}
	if len(tagged) != 2 {
		return false
	}
	switch tag {
	case "boolean":
		value, ok := actual.(Bool)
		want, wantOK := tagged[1].(bool)
		return ok && wantOK && bool(value) == want
	case "string":
		value, ok := actual.(Str)
		want, wantOK := tagged[1].(string)
		return ok && wantOK && string(value) == want
	case "integer":
		value, ok := actual.(Int)
		number, wantOK := tagged[1].(json.Number)
		if !ok || !wantOK {
			return false
		}
		want, err := number.Int64()
		return err == nil && int64(value) == want
	case "float":
		value, ok := actual.(Float)
		number, wantOK := tagged[1].(json.Number)
		if !ok || !wantOK {
			return false
		}
		want, err := number.Float64()
		return err == nil && !math.IsNaN(want) && !math.IsInf(want, 0) && math.Float64bits(float64(value)) == math.Float64bits(want)
	case "array":
		values, ok := actual.(Arr)
		want, wantOK := tagged[1].([]any)
		if !ok || !wantOK || len(values) != len(want) {
			return false
		}
		for i, value := range values {
			if !toolCallCorpusTypedEqual(value, want[i]) {
				return false
			}
		}
		return true
	case "object":
		values, ok := actual.(Obj)
		want, wantOK := tagged[1].(map[string]any)
		if !ok || !wantOK || len(values) != len(want) {
			return false
		}
		seen := map[string]bool{}
		for _, member := range values {
			expectedValue, present := want[member.Key]
			if !present || seen[member.Key] || !toolCallCorpusTypedEqual(member.Val, expectedValue) {
				return false
			}
			seen[member.Key] = true
		}
		return true
	default:
		return false
	}
}

func TestToolCallCertifiedCorpus(t *testing.T) {
	root := filepath.Join("conformance", "priv", "conformance", "application-profiles", "tool-call-artifact")
	indexBytes, err := os.ReadFile(filepath.Join(root, "index.json"))
	if err != nil {
		t.Fatal("official tool-call corpus required", err)
	}
	indexHash := sha256.Sum256(indexBytes)
	if hex.EncodeToString(indexHash[:]) != toolCallCorpusIndexPin {
		t.Fatal("uncertified tool-call corpus index")
	}
	var index toolCallCorpusIndex
	toolCallCorpusMetadata(t, indexBytes, &index)
	if index.CaseCount != 745 || index.ValidCount != 111 || index.CaseCount-index.ValidCount != 634 ||
		index.Format != "bap-tool-call-artifact/1" || index.Profile != "io.bounded-authority/mcp-tool-call" || index.Revision != "2026-07-28" ||
		index.SourceSchemaSHA256 != "ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203" || len(index.Files) != 2 {
		t.Fatal("certified tool-call identity/counts")
	}
	allowed := map[string]bool{"index.json": true, "cases.json": true, "raw-frames.bin": true, "README.md": true}
	directory, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	present := map[string]bool{}
	for _, entry := range directory {
		info, err := entry.Info()
		if err != nil || !allowed[entry.Name()] || entry.Type()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			t.Fatal("closed regular-file tool-call corpus roster")
		}
		present[entry.Name()] = true
	}
	// README.md is optional human documentation, never an unindexed case source.
	if !present["index.json"] || !present["cases.json"] || !present["raw-frames.bin"] {
		t.Fatal("missing certified data file")
	}
	files := map[string][]byte{}
	for _, entry := range index.Files {
		if entry.Path != "cases.json" && entry.Path != "raw-frames.bin" || files[entry.Path] != nil || entry.Bytes < 0 {
			t.Fatal("exact unique indexed data paths")
		}
		raw, err := os.ReadFile(filepath.Join(root, entry.Path))
		if err != nil || len(raw) != entry.Bytes {
			t.Fatal("certified data byte count")
		}
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != entry.SHA256 {
			t.Fatal("certified data checksum")
		}
		files[entry.Path] = raw
	}
	if len(files) != 2 {
		t.Fatal("exact two indexed data files")
	}
	var corpus toolCallCorpusCases
	toolCallCorpusMetadata(t, files["cases.json"], &corpus)
	if len(corpus.Cases) != index.CaseCount {
		t.Fatal("complete certified case count")
	}

	fields := []string{"Artifact", "ArtifactDigest", "ArtifactFormat", "Operation", "CastArguments", "Credentials", "DispatchParameters", "Verification"}
	outputType := reflect.TypeOf(PreparedToolCall{})
	if outputType.NumField() != len(fields) {
		t.Fatal("preparation output gained fields, including possible authority")
	}
	for _, name := range fields {
		if _, ok := outputType.FieldByName(name); !ok {
			t.Fatal("preparation output shape")
		}
	}

	frames := files["raw-frames.bin"]
	nextOffset := 0
	seen := map[string]bool{}
	calls, validAgreed, invalidAgreed := 0, 0, 0
	for _, row := range corpus.Cases {
		if row.ID == "" || seen[row.ID] {
			t.Fatal("closed unique case IDs")
		}
		seen[row.ID] = true
		if row.RawOffset != nextOffset || row.RawBytes < 0 || row.RawOffset < 0 || row.RawOffset > len(frames) || row.RawBytes > len(frames)-row.RawOffset {
			t.Fatal("original raw frame ranges must be complete, contiguous, and in bounds")
		}
		end := row.RawOffset + row.RawBytes
		nextOffset = end
		// Slice the ORIGINAL sidecar bytes. A capacity limit prevents an accidental
		// append from touching another case. This is not a parse/re-encode operation.
		raw := frames[row.RawOffset:end:end]
		t.Run(row.ID, func(t *testing.T) {
			bounds, err := BoundsNew(row.Bounds)
			if err != nil {
				t.Fatal("fixture Bounds constructor prerequisite; not an API refusal", err)
			}
			context := ToolCallContext{ArtifactFormat: row.Context.ArtifactFormat, Operation: row.Context.Operation,
				RequiredCapabilities: row.Context.RequiredCapabilities, TransitMetadataKeys: row.Context.TransitMetadataKeys}
			original := append([]byte(nil), raw...)
			calls++
			prepared, err := PrepareToolCall(raw, context, &bounds)
			if !bytes.Equal(original, raw) {
				t.Fatal("preparation mutated original received bytes")
			}
			switch row.Expected.Verdict {
			case "invalid":
				if row.Expected.Artifact != "" || row.Expected.Digest != "" || row.Expected.CastArguments != nil || row.Expected.DispatchParameters != nil || row.Expected.Grant != "" || row.Expected.Proof != "" || row.Expected.RequestDigest != "" {
					t.Fatal("invalid metadata carries unexpected positive material")
				}
				if err != ErrInvalid || !reflect.DeepEqual(prepared, PreparedToolCall{}) {
					t.Fatalf("expected closed preparation refusal; err=%v", err)
				}
				invalidAgreed++
			case "valid":
				if err != nil {
					t.Fatalf("expected preparation success; err=%v", err)
				}
				artifact := toolCallCorpusB64(t, row.Expected.Artifact)
				digest := toolCallCorpusB64(t, row.Expected.Digest)
				if len(artifact) == 0 || len(digest) != 32 || !bytes.Equal(prepared.Artifact, artifact) || !bytes.Equal(prepared.ArtifactDigest[:], digest) || prepared.ArtifactDigest == ([32]byte{}) {
					t.Fatal("independent exact artifact/digest disagreement")
				}
				if prepared.ArtifactFormat != row.Context.ArtifactFormat || prepared.Operation != row.Context.Operation || prepared.Verification != DecodeVerificationNotEvaluated {
					t.Fatal("preparation identity/verification marker disagreement")
				}
				if prepared.Credentials != (Credentials{Grant: row.Expected.Grant, Proof: row.Expected.Proof}) {
					t.Fatal("raw carried credentials changed")
				}
				if !toolCallCorpusTypedEqual(prepared.CastArguments, row.Expected.CastArguments) || !toolCallCorpusTypedEqual(prepared.DispatchParameters, row.Expected.DispatchParameters) {
					t.Fatal("independent explicit tagged projection disagreement")
				}
				// Decoding begins only AFTER the actual public preparation call, and only
				// over its canonical artifact, never over an original malformed frame.
				decoded, decodeErr := JsonDecode(prepared.Artifact, &bounds)
				if decodeErr != nil || !reflect.DeepEqual(decoded, prepared.DispatchParameters) {
					t.Fatal("dispatch must be the exact canonical readback")
				}
				object, ok := decoded.(Obj)
				if !ok {
					t.Fatal("canonical params object")
				}
				var arguments Value = Obj{}
				for _, member := range object {
					if member.Key == "_meta" {
						t.Fatal("top-level metadata reached dispatch")
					}
					if member.Key == "arguments" {
						arguments = member.Val
					}
				}
				if !reflect.DeepEqual(arguments, prepared.CastArguments) {
					t.Fatal("arguments must come from canonical dispatch")
				}
				reencoded, encodeErr := JcsEncode(decoded, &bounds)
				if encodeErr != nil || !bytes.Equal(reencoded, artifact) {
					t.Fatal("exact independent canonical artifact bytes")
				}
				receivedDigest, digestErr := ArtifactDigest(prepared.Artifact, &bounds)
				if digestErr != nil || receivedDigest != prepared.ArtifactDigest {
					t.Fatal("public artifact digest correspondence")
				}
				expectedRequest := toolCallCorpusB64(t, row.Expected.RequestDigest)
				if len(expectedRequest) != 32 {
					t.Fatal("independent request digest width")
				}
				request, requestErr := (Profile{}).RequestDigest(prepared.Operation, prepared.CastArguments, &bounds)
				if requestErr != nil || request != row.Expected.RequestDigest {
					t.Fatal("major-2 request digest/projection disagreement")
				}
				validAgreed++
			default:
				t.Fatal("unknown certified verdict")
			}
		})
	}
	if nextOffset != len(frames) || len(seen) != 745 || calls != 745 || validAgreed != 111 || invalidAgreed != 634 {
		t.Fatalf("incomplete corpus execution: calls=%d valid=%d invalid=%d", calls, validAgreed, invalidAgreed)
	}
	t.Logf("TOOL_CALL_CORPUS calls=%d valid=%d invalid=%d original_raw_bytes=%d verification=not_evaluated", calls, validAgreed, invalidAgreed, len(frames))
}
