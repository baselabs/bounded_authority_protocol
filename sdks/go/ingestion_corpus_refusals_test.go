// Runtime, constructor, raw JSON, and native type outcomes are distinct.
package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func icAllCorpusCases(t *testing.T) map[string]Obj {
	t.Helper()
	if ingestionCorpusPath == "" {
		t.Fatal("explicit corpus required")
	}
	raw, e := os.ReadFile(filepath.Join(ingestionCorpusPath, "index.json"))
	if e != nil {
		t.Fatal(e)
	}
	indexHash := sha256.Sum256(raw)
	if hex.EncodeToString(indexHash[:]) != ingestionCorpusPin {
		t.Fatal("corpus index pin")
	}
	index := rcObj(rcRead(filepath.Join(ingestionCorpusPath, "index.json")))
	for _, v := range rcArr(rcGet(index, "files")) {
		entry := rcObj(v)
		name := rcStr(rcGet(entry, "path"))
		if filepath.Base(name) != name {
			t.Fatal("closed corpus path")
		}
		data, e := os.ReadFile(filepath.Join(ingestionCorpusPath, name))
		if e != nil || len(data) != int(rcInt(rcGet(entry, "bytes"))) {
			t.Fatal("corpus bytes")
		}
		hash := sha256.Sum256(data)
		if hex.EncodeToString(hash[:]) != rcStr(rcGet(entry, "sha256")) {
			t.Fatal("corpus file hash")
		}
	}
	out := map[string]Obj{}
	for i := 1; i <= 18; i++ {
		for _, v := range rcArr(rcRead(filepath.Join(ingestionCorpusPath, "ingestion-cases-"+strconv.Itoa(i)+".json"))) {
			o := rcObj(v)
			id := rcStr(rcGet(o, "id"))
			if out[id] != nil {
				t.Fatal("duplicate corpus ID")
			}
			out[id] = o
		}
	}
	if len(out) != 278 {
		t.Fatal("corpus count")
	}
	return out
}
func icRestoreCorpus(row Obj) Obj {
	input := rcClone(rcGet(row, "input")).(Obj)
	if recipes := rcGet(row, "runtime_recipes"); recipes != nil {
		for _, v := range rcArr(recipes) {
			m := rcObj(v)
			var value Value
			switch rcStr(rcGet(m, "kind")) {
			case "integer_decimal":
				n, e := strconv.ParseInt(rcStr(rcGet(m, "value")), 10, 64)
				rcNeed(e == nil, "runtime int64 recipe")
				value = Int(n)
			case "float_lexeme":
				n, e := strconv.ParseFloat(rcStr(rcGet(m, "value")), 64)
				rcNeed(e == nil, "runtime float recipe")
				value = Float(n)
			case "text_repeat":
				value = Str(strings.Repeat(rcStr(rcGet(m, "unit")), int(rcInt(rcGet(m, "count")))))
			case "utf8_text_chunks", "invalid_utf8_text":
				raw := []byte{}
				for _, chunk := range rcArr(rcGet(m, "hex_chunks")) {
					b, e := hex.DecodeString(rcStr(chunk))
					rcNeed(e == nil, "real UTF8 bytes recipe")
					raw = append(raw, b...)
				}
				value = Str(string(raw))
			case "raw_bytes":
				panic("raw byte slices cannot inhabit Go string fields; compiler lane required")
			default:
				panic("unhandled corpus recipe")
			}
			input = rcReplace(input, rcArr(rcGet(m, "path")), value).(Obj)
		}
	}
	return input
}
func icTypedRecord(input Obj) (ArtifactFacts, IngestionRecord, Bounds) {
	native, block := rcNative("ArtifactFacts", rcObj(rcGet(input, "facts")), "corpus-runtime", "facts")
	rcNeed(block == nil, "classified runtime facts must inhabit Go type")
	record := rcObj(rcGet(input, "record"))
	var retention Retention
	if retained, ok := rcGet(record, "retention").(Obj); ok {
		switch rcStr(rcGet(retained, "tag")) {
		case "bytes_digest":
			retention = RetainedBytesDigest{Digest: rcHash(rcGet(retained, "digest"))}
		case "immutable_pointer":
			retention = RetainedPointer{Location: rcStr(rcGet(retained, "location")), Generation: rcStr(rcGet(retained, "generation"))}
		default:
			panic("uninhabitable retention entered runtime lane")
		}
	} else {
		_, ok := rcGet(record, "retention").(Null)
		rcNeed(ok, "only nil retention is representable here")
	}
	overrides := map[string]int{}
	for _, m := range rcObj(rcGet(input, "bounds")) {
		overrides[m.Key] = int(rcInt(m.Val))
	}
	bounds, e := BoundsNew(overrides)
	rcNeed(e == nil, "runtime Bounds must be constructible")
	return native.Interface().(ArtifactFacts), IngestionRecord{RecordID: rcStr(rcGet(record, "record_id")), EvaluationTime: rcInt(rcGet(record, "evaluation_time")), Retention: retention}, bounds
}
func TestIngestionOfficialRuntimeRefusals(t *testing.T) {
	cases := icAllCorpusCases(t)
	base := icRestoreCorpus(cases["arrival-base-bytes"])
	f, r, b := icTypedRecord(base)
	found := false
	for _, row := range rcArr(rcRead(filepath.Join(ingestionCorpusPath, "arrivals-1.json"))) {
		a := rcObj(row)
		if rcStr(rcGet(a, "id")) == "base" {
			if actual := icVerifyArrival(t, a, nil); actual != f {
				t.Fatal("real positive facts mismatch")
			}
			found = true
		}
	}
	if !found {
		t.Fatal("known positive arrival not observed")
	}
	if _, e := IngestionReferenceDigest(f, r, &b); e != nil {
		t.Fatal("runtime lane positive control", e)
	}
	for _, id := range ingestionCorpusRuntimeIDs {
		row := cases[id]
		if rcStr(rcGet(rcObj(rcGet(row, "expected")), "verdict")) != "invalid" {
			t.Fatal("wrong runtime partition expectation")
		}
		f, r, b := icTypedRecord(icRestoreCorpus(row))
		ingestionInvalid(t, f, r, &b)
	}
	t.Log("INGESTION_CORPUS runtime_invalid_api=59; unrepresentable shapes/types were not called")
}
func TestIngestionOfficialConstructorAndRawBoundaries(t *testing.T) {
	cases := icAllCorpusCases(t)
	if _, e := BoundsNew(nil); e != nil {
		t.Fatal("Bounds constructor positive", e)
	}
	for _, id := range ingestionCorpusConstructorIDs {
		values := rcObj(rcGet(rcObj(rcGet(cases[id], "input")), "bounds"))
		overrides := map[string]int{}
		for _, m := range values {
			overrides[m.Key] = int(rcInt(m.Val))
		}
		if _, e := BoundsNew(overrides); e != ErrInvalid {
			t.Fatal("constructor must refuse", id, e)
		}
	}
	if _, e := JsonDecode([]byte(`{"record_id":"positive"}`), nil); e != nil {
		t.Fatal("raw JSON positive", e)
	}
	for _, id := range ingestionCorpusRawIDs {
		if _, e := JsonDecode(rcB64(rcGet(cases[id], "raw_json_base64url")), nil); e != ErrInvalid {
			t.Fatal("raw duplicate boundary", id, e)
		}
	}
	// A Go string can contain invalid UTF-8. This is a separate real API
	// supplement, not the corpus raw []byte input represented by a compiler case.
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedPointer{Location: "positive", Generation: "g"})
	if _, e := IngestionReferenceDigest(f, r, nil); e != nil {
		t.Fatal("UTF-8 supplement positive control", e)
	}
	r.Retention = RetainedPointer{Location: string([]byte{0xff}), Generation: "g"}
	ingestionInvalid(t, f, r, nil)
	t.Log("INGESTION_CORPUS bounds_constructor_invalid=12 raw_decoder_invalid=2 invalid_utf8_string_supplement=1; raw []byte compiler outcome is separate")
}

var ingestionCorpusRuntimeIDs = []string{"invalid-fact-version-110", "invalid-fact-version-111", "invalid-fact-issued_at-121", "invalid-fact-not_before-122", "invalid-fact-expires_at-123", "invalid-fact-invocation_id-124", "invalid-fact-invocation_id-125", "invalid-fact-operation-126", "invalid-fact-operation-127", "invalid-fact-artifact_format-128", "zero-fact-grant_hash", "zero-fact-artifact_digest", "out-of-magnitude-expires_at--1", "out-of-magnitude-expires_at-1", "out-of-magnitude-issued_at--1", "out-of-magnitude-issued_at-1", "out-of-magnitude-not_before--1", "out-of-magnitude-not_before-1", "out-of-magnitude-proof_issued_at--1", "out-of-magnitude-proof_issued_at-1", "invalid-issuer-empty", "invalid-issuer-over", "invalid-issuer-uri", "invalid-issuer-surrogate", "invalid-grant_id-empty", "invalid-grant_id-over", "invalid-grant_id-uri", "invalid-grant_id-surrogate", "invalid-matched_audience-empty", "invalid-matched_audience-over", "invalid-matched_audience-uri", "invalid-matched_audience-surrogate", "invalid-proof_id-empty", "invalid-proof_id-over", "invalid-proof_id-uri", "invalid-proof_id-surrogate", "invalid-record-id-198", "invalid-record-id-199", "invalid-record-id-200", "invalid-record-id-201", "invalid-evaluation-208", "invalid-evaluation-209", "symmetric-tight-over--3", "symmetric-tight-over-3", "fixed-version-tight-bound", "closed-retention-213", "invalid-retained-digest-32", "invalid-pointer-location-empty", "invalid-pointer-location-over", "invalid-pointer-location-surrogate", "invalid-pointer-generation-empty", "invalid-pointer-generation-over", "invalid-pointer-generation-surrogate", "pointer-location-tightened", "pointer-generation-tightened", "pointer-utf8-byte-over", "record-id-tightened", "invalid-bounds-249", "invalid-bounds-257"}
var ingestionCorpusConstructorIDs = []string{"invalid-bounds-243", "invalid-bounds-244", "invalid-bounds-246", "invalid-bounds-247", "invalid-bounds-248", "invalid-bounds-250", "invalid-bounds-251", "invalid-bounds-252", "invalid-bounds-254", "invalid-bounds-255", "invalid-bounds-256", "invalid-bounds-258"}
var ingestionCorpusRawIDs = []string{"duplicate-record-member", "duplicate-escaped-record-member"}

// These are metadata shapes that cannot inhabit native fixed structs. The
// compiler control separately proves extra fields and positional arities, while
// keyed omissions compile as complete zero-bearing values. Neither is counted
// as a runtime API refusal of an absent field.
func TestIngestionOfficialBoundaryPartition(t *testing.T) {
	cases := icAllCorpusCases(t)
	seen := map[string]string{}
	take := func(id, lane string) {
		t.Helper()
		_, ok := cases[id]
		if !ok || seen[id] != "" {
			t.Fatal("missing/duplicate partition case", id)
		}
		seen[id] = lane
	}
	valid := 0
	for id, row := range cases {
		if rcStr(rcGet(rcObj(rcGet(row, "expected")), "verdict")) == "valid" {
			take(id, "valid_api")
			valid++
		}
	}
	for _, id := range ingestionCorpusRuntimeIDs {
		take(id, "runtime_invalid_api")
	}
	for _, tc := range ingestionCorpusCompilerControls {
		take(tc.name, "compiler_type")
		if tc.name == "raw-pointer-location-bytes" {
			row := cases[tc.name]
			recipe := rcObj(rcArr(rcGet(row, "runtime_recipes"))[0])
			if rcStr(rcGet(recipe, "kind")) != "raw_bytes" || string(rcB64(rcGet(recipe, "base64url"))) != string([]byte{0xff}) {
				t.Fatal("compiler raw bytes source must match official recipe")
			}
		}
	}
	for _, id := range ingestionCorpusConstructorIDs {
		take(id, "bounds_constructor")
	}
	for _, id := range ingestionCorpusRawIDs {
		take(id, "raw_json")
	}
	types := map[string]reflect.Type{"facts": reflect.TypeOf(ArtifactFacts{}), "record": reflect.TypeOf(IngestionRecord{}), "bytes_digest": reflect.TypeOf(RetainedBytesDigest{}), "immutable_pointer": reflect.TypeOf(RetainedPointer{})}
	fields := map[string][]string{"facts": rcFactFields, "record": {"record_id", "evaluation_time", "retention"}, "bytes_digest": {"digest"}, "immutable_pointer": {"location", "generation"}}
	for _, id := range ingestionCorpusShapeIDs {
		take(id, "native_shape")
		row := cases[id]
		if rcStr(rcGet(rcObj(rcGet(row, "expected")), "verdict")) != "invalid" {
			t.Fatal("shape reference expectation", id)
		}
		input := rcObj(rcGet(row, "input"))
		kind := "facts"
		value := rcObj(rcGet(input, "facts"))
		if strings.Contains(id, "record") {
			kind = "record"
			value = rcObj(rcGet(input, "record"))
		} else if strings.HasPrefix(id, "closed-retention-") {
			value = rcObj(rcGet(rcObj(rcGet(input, "record")), "retention"))
			kind = rcStr(rcGet(value, "tag"))
			value = rcDelete(value, "tag")
		}
		typ := types[kind]
		names := fields[kind]
		if typ == nil || typ.NumField() != len(names) {
			t.Fatal("actual closed native field count", kind)
		}
		declared := map[string]bool{}
		for _, name := range names {
			declared[name] = true
		}
		mismatch := len(value) != len(names)
		present := map[string]bool{}
		for _, m := range value {
			if !declared[m.Key] || present[m.Key] {
				mismatch = true
			}
			present[m.Key] = true
		}
		for _, name := range names {
			if !present[name] {
				mismatch = true
			}
		}
		if !mismatch {
			t.Fatal("shape partition accidentally represents exact native field set", id)
		}
	}
	if valid != 108 || len(ingestionCorpusRuntimeIDs) != 59 || len(ingestionCorpusCompilerControls) != 68 || len(ingestionCorpusShapeIDs) != 29 || len(ingestionCorpusConstructorIDs) != 12 || len(ingestionCorpusRawIDs) != 2 || len(seen) != 278 {
		t.Fatal("complete disjoint corpus partition", valid, len(seen))
	}
	t.Log("INGESTION_PARTITION cases=278 valid_api=108 invalid_api=59 compiler_type=68 native_shape=29 bounds_constructor=12 raw_json=2; native_shape is a structural obligation, not an absent-field API verdict")
}

var ingestionCorpusShapeIDs = []string{"missing-fact-artifact_digest", "missing-fact-artifact_format", "missing-fact-authorization", "missing-fact-expires_at", "missing-fact-grant_hash", "missing-fact-grant_id", "missing-fact-holder_thumbprint", "missing-fact-invocation_id", "missing-fact-issued_at", "missing-fact-issuer", "missing-fact-issuer_key_fingerprint", "missing-fact-matched_audience", "missing-fact-not_before", "missing-fact-operation", "missing-fact-proof_id", "missing-fact-proof_issued_at", "missing-fact-request_hash", "missing-fact-version", "extra-fact", "wrong-facts-type-107", "missing-record-record_id", "missing-record-evaluation_time", "missing-record-retention", "extra-record", "closed-retention-218", "closed-retention-219", "closed-retention-220", "closed-retention-221", "closed-retention-222"}
