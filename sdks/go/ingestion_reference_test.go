package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

var _ func(ArtifactFacts, IngestionRecord, *Bounds) ([32]byte, error) = IngestionReferenceDigest
var _ Retention = RetainedBytesDigest{}
var _ Retention = RetainedPointer{}

// Embedding a public variant promotes its private interface method. A sealed
// interface alone cannot close Go embedding; the API's exact type switch must.
type ingestionEmbeddedRetention struct{ RetainedBytesDigest }

func ingestionRecordFor(a recoveryArrival, retention Retention) IngestionRecord {
	return IngestionRecord{RecordID: "urn:ingestion:record", EvaluationTime: a.expected.EvaluationTime, Retention: retention}
}
func ingestionFactsFor(t *testing.T, args Value) (recoveryArrival, ArtifactFacts) {
	t.Helper()
	a := recoveryArrivalFor(t, args)
	_, f := recoveryBoth(t, a, recoveryContextFor(a), nil)
	return a, f
}
func ingestionInvalid(t *testing.T, f ArtifactFacts, r IngestionRecord, b *Bounds) {
	t.Helper()
	got, err := IngestionReferenceDigest(f, r, b)
	if err != ErrInvalid || got != ([32]byte{}) {
		t.Fatalf("ingestion refusal: err=%v", err)
	}
}

// Test-only encoder over actual finite values. Certified independent known
// answers bind every frame separately, including the fixed version.
func ingestionOracle(t *testing.T, f ArtifactFacts, r IngestionRecord) ([]byte, [32]byte) {
	t.Helper()
	i64 := func(v int64) []byte { var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(v)); return b[:] }
	frame := func(parts ...[]byte) []byte {
		var b bytes.Buffer
		for _, part := range parts {
			var n [8]byte
			binary.BigEndian.PutUint64(n[:], uint64(len(part)))
			b.Write(n[:])
			b.Write(part)
		}
		return b.Bytes()
	}
	facts := frame(i64(int64(f.Version)), []byte(f.Issuer), []byte(f.GrantID), []byte(f.MatchedAudience), f.IssuerKeyFingerprint[:], f.HolderThumbprint[:], i64(f.IssuedAt), i64(f.NotBefore), i64(f.ExpiresAt), []byte(f.ProofID), []byte(f.InvocationID), []byte(f.Operation), i64(f.ProofIssuedAt), f.GrantHash[:], f.RequestHash[:], f.ArtifactDigest[:], []byte(f.ArtifactFormat))
	record := frame([]byte(r.RecordID), i64(r.EvaluationTime))
	prefix := []byte("BAP-ARTIFACT-PROOF\x00INGESTION\x00")
	preimage := append(append([]byte{}, prefix...), frame(facts, record)...)
	switch retained := r.Retention.(type) {
	case RetainedBytesDigest:
		preimage = append(preimage, 0)
		preimage = append(preimage, frame(retained.Digest[:])...)
	case RetainedPointer:
		preimage = append(preimage, 1)
		preimage = append(preimage, frame([]byte(retained.Location), []byte(retained.Generation))...)
	default:
		t.Fatal("oracle requires a ruled retention alternative")
	}
	return preimage, sha256.Sum256(preimage)
}
func TestIngestionClosedTypes(t *testing.T) {
	for _, tc := range []struct {
		value  any
		fields []string
	}{{IngestionRecord{}, []string{"RecordID", "EvaluationTime", "Retention"}}, {RetainedPointer{}, []string{"Location", "Generation"}}, {RetainedBytesDigest{}, []string{"Digest"}}} {
		typ := reflect.TypeOf(tc.value)
		if typ.NumField() != len(tc.fields) {
			t.Fatal("closed type field count")
		}
		for _, name := range tc.fields {
			if _, ok := typ.FieldByName(name); !ok {
				t.Fatal("closed type field name")
			}
		}
	}
	digest, _ := reflect.TypeOf(RetainedBytesDigest{}).FieldByName("Digest")
	if digest.Type != reflect.TypeOf([32]byte{}) {
		t.Fatal("retained fixed width")
	}
	evaluation, _ := reflect.TypeOf(IngestionRecord{}).FieldByName("EvaluationTime")
	if evaluation.Type.Kind() != reflect.Int64 {
		t.Fatal("record time must be int64")
	}
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedBytesDigest{Digest: f.ArtifactDigest})
	var nilPointer *RetainedPointer
	for _, retained := range []Retention{nil, nilPointer, &RetainedPointer{Location: "x", Generation: "g"}, &RetainedBytesDigest{Digest: f.ArtifactDigest}, ingestionEmbeddedRetention{RetainedBytesDigest{Digest: f.ArtifactDigest}}} {
		r.Retention = retained
		ingestionInvalid(t, f, r, nil)
	}
}
func TestIngestionRealFactsDeterminismAndOracle(t *testing.T) {
	for i := 0; i < 32; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			a, f := ingestionFactsFor(t, Obj{{Key: "count", Val: Int(i)}})
			for _, retained := range []Retention{RetainedBytesDigest{Digest: f.ArtifactDigest}, RetainedPointer{Location: " actual object\x00 ", Generation: "generation"}} {
				r := ingestionRecordFor(a, retained)
				_, want := ingestionOracle(t, f, r)
				got, err := IngestionReferenceDigest(f, r, nil)
				if err != nil || got != want {
					t.Fatal("real facts oracle disagreement", err)
				}
				again, err := IngestionReferenceDigest(f, r, nil)
				if err != nil || again != got {
					t.Fatal("nondeterministic output")
				}
			}
		})
	}
}
func TestIngestionSixIsolatedVerifiedFacts(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedPointer{Location: "same object", Generation: "same generation"})
	baseline, err := IngestionReferenceDigest(f, r, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*recoveryArrival)
	}{
		{"MatchedAudience", func(x *recoveryArrival) { x.expected.Audience = "receiver-other" }},
		{"ProofID", func(x *recoveryArrival) { x.proof.ProofID = "fresh-proof" }},
		{"ProofIssuedAt", func(x *recoveryArrival) { x.proof.IssuedAt = 999 }},
		{"InvocationID", func(x *recoveryArrival) {
			x.proof.InvocationID = "550e8400-e29b-41d4-a716-446655440001"
			x.expected.InvocationID = x.proof.InvocationID
		}},
		{"ArtifactDigest", func(x *recoveryArrival) {
			digest, e := ArtifactDigest([]byte("different actually received artifact"), nil)
			if e != nil {
				t.Fatal(e)
			}
			x.proof.ArtifactDigest = digest
			x.expected.ArtifactDigest = digest
		}},
		{"ArtifactFormat", func(x *recoveryArrival) {
			x.proof.ArtifactFormat = "other format"
			x.expected.ArtifactFormat = x.proof.ArtifactFormat
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := a
			tc.change(&x)
			x.sign(t)
			_, facts := recoveryBoth(t, x, recoveryContextFor(x), nil)
			left, right := reflect.ValueOf(f), reflect.ValueOf(facts)
			differences := []string{}
			for i := 0; i < left.NumField(); i++ {
				if !reflect.DeepEqual(left.Field(i).Interface(), right.Field(i).Interface()) {
					differences = append(differences, left.Type().Field(i).Name)
				}
			}
			if !reflect.DeepEqual(differences, []string{tc.name}) {
				t.Fatal("real verification changed unintended facts fields", differences)
			}
			got, e := IngestionReferenceDigest(facts, r, nil)
			if e != nil || got == baseline {
				t.Fatal("isolated verified field omitted", e)
			}
		})
	}
}
func TestIngestionSixteenConstructedFactContrasts(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedPointer{Location: "object", Generation: "generation"})
	baseline, err := IngestionReferenceDigest(f, r, nil)
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{"Issuer", "GrantID", "MatchedAudience", "IssuerKeyFingerprint", "HolderThumbprint", "IssuedAt", "NotBefore", "ExpiresAt", "ProofID", "InvocationID", "Operation", "ProofIssuedAt", "GrantHash", "RequestHash", "ArtifactDigest", "ArtifactFormat"}
	for _, name := range fields {
		t.Run(name, func(t *testing.T) {
			constructed := f
			field := reflect.ValueOf(&constructed).Elem().FieldByName(name)
			switch field.Kind() {
			case reflect.String:
				if name == "InvocationID" {
					field.SetString("550e8400-e29b-41d4-a716-446655440001")
				} else {
					field.SetString("different " + field.String())
				}
			case reflect.Int64:
				field.SetInt(field.Int() + 1)
			case reflect.Array:
				field.Index(0).SetUint(field.Index(0).Uint() ^ 1)
			default:
				t.Fatal("unclassified field")
			}
			got, e := IngestionReferenceDigest(constructed, r, nil)
			if e != nil || got == baseline {
				t.Fatal("constructed-value field omitted", e)
			}
		})
	}
	// No valid alternative Version exists. The108 independent known answers and17
	// omission controls, rather than a fake version3 acceptance, prove that frame.
}
func TestIngestionRecordAndRetentionSensitivity(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	bytesRecord := ingestionRecordFor(a, RetainedBytesDigest{Digest: f.ArtifactDigest})
	baseline, err := IngestionReferenceDigest(f, bytesRecord, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := f.ArtifactDigest
	other[0] ^= 1
	for _, r := range []IngestionRecord{{RecordID: "different", EvaluationTime: 1000, Retention: bytesRecord.Retention}, {RecordID: bytesRecord.RecordID, EvaluationTime: 999, Retention: bytesRecord.Retention}, {RecordID: bytesRecord.RecordID, EvaluationTime: 1000, Retention: RetainedBytesDigest{Digest: other}}} {
		got, e := IngestionReferenceDigest(f, r, nil)
		if e != nil || got == baseline {
			t.Fatal("record/retained digest member omitted", e)
		}
	}
	pointer := ingestionRecordFor(a, RetainedPointer{Location: Base64urlEncode(f.ArtifactDigest[:]), Generation: "generation"})
	pointerDigest, e := IngestionReferenceDigest(f, pointer, nil)
	if e != nil || pointerDigest == baseline {
		t.Fatal("retention tag separation")
	}
	for _, value := range []RetainedPointer{{Location: "other", Generation: "generation"}, {Location: Base64urlEncode(f.ArtifactDigest[:]), Generation: "other"}} {
		pointer.Retention = value
		got, e := IngestionReferenceDigest(f, pointer, nil)
		if e != nil || got == pointerDigest {
			t.Fatal("pointer member omitted", e)
		}
	}
	// artifactFixture hashes this exact real input with the artifact domain.
	plain := sha256.Sum256([]byte("actual received artifact"))
	if plain == f.ArtifactDigest {
		t.Fatal("profile/plain SHA control collapsed")
	}
	bytesRecord.Retention = RetainedBytesDigest{Digest: plain}
	got, e := IngestionReferenceDigest(f, bytesRecord, nil)
	if e != nil || got == baseline {
		t.Fatal("plain SHA must remain valid/different", e)
	}
}
func TestIngestionEncodedIntegerBoundsAndRecoveryExcludedTimes(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedBytesDigest{Digest: f.ArtifactDigest})
	small := f
	small.IssuedAt = -2
	small.NotBefore = -2
	small.ExpiresAt = 2
	small.ProofIssuedAt = -2
	b, e := BoundsNew(map[string]int{"integer_magnitude": 2})
	if e != nil {
		t.Fatal(e)
	}
	for _, time := range []int64{-2, 0, 2} {
		x := r
		x.EvaluationTime = time
		if _, e := IngestionReferenceDigest(small, x, &b); e != nil {
			t.Fatal("exact symmetric boundary", e)
		}
	}
	for _, time := range []int64{-3, 3} {
		for _, field := range []string{"IssuedAt", "NotBefore", "ExpiresAt", "ProofIssuedAt"} {
			x := small
			reflect.ValueOf(&x).Elem().FieldByName(field).SetInt(time)
			y := r
			y.EvaluationTime = 0
			ingestionInvalid(t, x, y, &b)
		}
		y := r
		y.EvaluationTime = time
		ingestionInvalid(t, small, y, &b)
	}
	one, _ := BoundsNew(map[string]int{"integer_magnitude": 1})
	versionOnly := small
	versionOnly.IssuedAt = 0
	versionOnly.NotBefore = 0
	versionOnly.ExpiresAt = 1
	versionOnly.ProofIssuedAt = 0
	r.EvaluationTime = 0
	ingestionInvalid(t, versionOnly, r, &one)
	maximum := int64(BoundsMaximum().IntegerMagnitude)
	for _, n := range []int64{-maximum, maximum} {
		x := small
		x.IssuedAt = -maximum
		x.NotBefore = -maximum
		x.ExpiresAt = maximum
		x.ProofIssuedAt = n
		y := r
		y.EvaluationTime = n
		if _, e := IngestionReferenceDigest(x, y, nil); e != nil {
			t.Fatal("compiled exact magnitude", e)
		}
	}
	for _, n := range []int64{-maximum - 1, maximum + 1, -1 << 63, 1<<63 - 1} {
		for _, field := range []string{"IssuedAt", "NotBefore", "ExpiresAt", "ProofIssuedAt"} {
			x := f
			reflect.ValueOf(&x).Elem().FieldByName(field).SetInt(n)
			ingestionInvalid(t, x, r, nil)
		}
		x := r
		x.EvaluationTime = n
		ingestionInvalid(t, f, x, nil)
	}
	huge := f
	huge.IssuedAt = -maximum - 1
	huge.NotBefore = -maximum - 1
	huge.ExpiresAt = maximum + 1
	huge.ProofIssuedAt = maximum + 1
	if _, e := RecoveryFingerprintForFacts(huge, recoveryContextFor(a), nil); e != nil {
		t.Fatal("RF8 must not inherit ingestion magnitude", e)
	}
	ingestionInvalid(t, huge, r, nil)
}
func TestIngestionNamedBoundsAndOpaquePointer(t *testing.T) {
	a, f := ingestionFactsFor(t, Str(strings.Repeat("argument", 20)))
	r := ingestionRecordFor(a, RetainedBytesDigest{Digest: f.ArtifactDigest})
	for _, key := range []string{"json_bytes", "jcs_bytes", "string_bytes", "key_bytes", "number_lexeme_bytes", "array_items", "object_members", "total_nodes", "depth"} {
		b, e := BoundsNew(map[string]int{key: 1})
		if e != nil {
			t.Fatal(e)
		}
		if _, e := IngestionReferenceDigest(f, r, &b); e != nil {
			t.Fatal("irrelevant argument/parser limit applied", key, e)
		}
	}
	for _, n := range []int{1, 8192} {
		b, e := BoundsNew(map[string]int{"retention_location_bytes": n})
		if e != nil || b.RetentionLocationBytes != n {
			t.Fatal("location bound constructor", n, e)
		}
	}
	for _, n := range []int{0, 8193} {
		if _, e := BoundsNew(map[string]int{"retention_location_bytes": n}); e != ErrInvalid {
			t.Fatal("invalid location bound", n)
		}
	}
	for _, location := range []string{"x", strings.Repeat("x", 8192), " not:a URI space ", "opaque\x00location", "é"} {
		r.Retention = RetainedPointer{Location: location, Generation: strings.Repeat("g", 512)}
		if _, e := IngestionReferenceDigest(f, r, nil); e != nil {
			t.Fatal("opaque pointer control", e)
		}
	}
	for _, tc := range []struct {
		ret   Retention
		key   string
		limit int
	}{{RetainedPointer{Location: "xx", Generation: "g"}, "retention_location_bytes", 1}, {RetainedPointer{Location: "é", Generation: "g"}, "retention_location_bytes", 1}, {RetainedPointer{Location: "x", Generation: "gg"}, "object_version_bytes", 1}} {
		r.Retention = tc.ret
		b, e := BoundsNew(map[string]int{tc.key: tc.limit})
		if e != nil {
			t.Fatal(e)
		}
		ingestionInvalid(t, f, r, &b)
	}
	for _, n := range []int{0, 8193} {
		b := BoundsMaximum()
		b.RetentionLocationBytes = n
		ingestionInvalid(t, f, r, &b)
	}
}
func TestIngestionClosedRefusals(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedBytesDigest{Digest: f.ArtifactDigest})
	for _, field := range []string{"Issuer", "GrantID", "MatchedAudience", "ProofID"} {
		for _, bad := range []string{"", "urn:bad%GG", "urn:bad<value>", string([]byte{255}), strings.Repeat("x", 513)} {
			x := f
			reflect.ValueOf(&x).Elem().FieldByName(field).SetString(bad)
			ingestionInvalid(t, x, r, nil)
		}
	}
	for _, field := range []string{"Operation", "ArtifactFormat"} {
		for _, bad := range []string{"", "\t", "é", strings.Repeat("x", 129)} {
			x := f
			reflect.ValueOf(&x).Elem().FieldByName(field).SetString(bad)
			ingestionInvalid(t, x, r, nil)
		}
	}
	for _, change := range []func(*ArtifactFacts){func(x *ArtifactFacts) { x.Version = 1 }, func(x *ArtifactFacts) { x.Authorization = Authorization(1) }, func(x *ArtifactFacts) { x.InvocationID = "INVALID" }, func(x *ArtifactFacts) { x.IssuedAt = x.ExpiresAt }, func(x *ArtifactFacts) { x.NotBefore = x.ExpiresAt }, func(x *ArtifactFacts) { x.GrantHash = [32]byte{} }, func(x *ArtifactFacts) { x.ArtifactDigest = [32]byte{} }} {
		x := f
		change(&x)
		ingestionInvalid(t, x, r, nil)
	}
	for _, id := range []string{"", "urn:bad%GG", string([]byte{255}), strings.Repeat("x", 513)} {
		x := r
		x.RecordID = id
		ingestionInvalid(t, f, x, nil)
	}
	for _, ret := range []Retention{nil, RetainedBytesDigest{}, RetainedPointer{}, RetainedPointer{Location: "x"}, RetainedPointer{Location: string([]byte{255}), Generation: "g"}, RetainedPointer{Location: "x", Generation: string([]byte{255})}, RetainedPointer{Location: strings.Repeat("x", 8193), Generation: "g"}, RetainedPointer{Location: "x", Generation: strings.Repeat("g", 513)}} {
		x := r
		x.Retention = ret
		ingestionInvalid(t, f, x, nil)
	}
}
func TestIngestionActualMaximumFinitePreimages(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	f.Issuer = strings.Repeat("i", 512)
	f.GrantID = strings.Repeat("g", 512)
	f.MatchedAudience = strings.Repeat("a", 512)
	f.ProofID = strings.Repeat("p", 512)
	f.Operation = strings.Repeat("o", 128)
	f.ArtifactFormat = strings.Repeat("f", 128)
	for _, tc := range []struct {
		ret  Retention
		size int
	}{{RetainedBytesDigest{Digest: f.ArtifactDigest}, 3298}, {RetainedPointer{Location: strings.Repeat("l", 8192), Generation: strings.Repeat("g", 512)}, 11978}} {
		r := ingestionRecordFor(a, tc.ret)
		r.RecordID = strings.Repeat("r", 512)
		preimage, want := ingestionOracle(t, f, r)
		if len(preimage) != tc.size {
			t.Fatal("actual bounded preimage size", len(preimage))
		}
		got, e := IngestionReferenceDigest(f, r, nil)
		if e != nil || got != want {
			t.Fatal("maximum finite preimage", e)
		}
	}
	// A real2**64 allocation is not executed or represented by a fake length.
}

func TestIngestionRecordIdentifier(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	r := ingestionRecordFor(a, RetainedBytesDigest{Digest: f.ArtifactDigest})
	cases := recoveryIdentifierCases()
	cases = append(cases, recoveryIdentifierCase{"empty-authority", "http://", true}, recoveryIdentifierCase{"empty-authority-path", "http:///path", true})
	for _, tc := range cases {
		r.RecordID = tc.value
		got, e := IngestionReferenceDigest(f, r, nil)
		if (e == nil) != tc.valid || (e != nil && (e != ErrInvalid || got != ([32]byte{}))) {
			t.Fatal("record identifier", tc.name, e)
		}
	}
}
func TestIngestionNativeZerosArePresentFields(t *testing.T) {
	a, f := ingestionFactsFor(t, Null{})
	keyed := IngestionRecord{RecordID: "record"}
	explicit := IngestionRecord{RecordID: "record", EvaluationTime: 0, Retention: nil}
	if keyed != explicit {
		t.Fatal("keyed omission is a full native zero field")
	}
	ingestionInvalid(t, f, keyed, nil)
	if (RetainedBytesDigest{}) != (RetainedBytesDigest{Digest: [32]byte{}}) {
		t.Fatal("zero retained digest construction")
	}
	r := ingestionRecordFor(a, RetainedBytesDigest{})
	ingestionInvalid(t, f, r, nil)
	b, e := BoundsNew(map[string]int{"retention_location_bytes": 1, "object_version_bytes": 1})
	if e != nil {
		t.Fatal(e)
	}
	r.Retention = RetainedPointer{Location: "x", Generation: "g"}
	if _, e := IngestionReferenceDigest(f, r, &b); e != nil {
		t.Fatal("exact tightened pointer accepted", e)
	}
}
