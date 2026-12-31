// shared schema/index integration. A required flag avoids shipping ignored paths.
package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var ingestionCorpusPath = filepath.Join("conformance", "priv", "conformance", "application-profiles", "detached-artifact-digests")

const ingestionCorpusPin = "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"

func icChunks(v Value) []byte {
	var out []byte
	for _, x := range rcArr(v) {
		b, e := hex.DecodeString(rcStr(x))
		rcNeed(e == nil, "corpus hex chunk")
		out = append(out, b...)
	}
	return out
}
func icVerifyArrival(t *testing.T, a Obj, overrides Obj) ArtifactFacts {
	t.Helper()
	e := rcClone(rcGet(a, "expected")).(Obj)
	for _, m := range overrides {
		e = rcSet(e, m.Key, m.Val)
	}
	key := rcObj(rcGet(e, "trusted_issuer"))
	nonce := NonceNotRequired()
	if _, null := rcGet(e, "nonce").(Null); !null {
		nonce = NonceRequired(rcStr(rcGet(e, "nonce")))
	}
	expected := ExpectedArtifact{TrustedIssuer: TrustedIssuer{KeyID: rcStr(rcGet(key, "key_id")), PublicKey: rcB64(rcGet(key, "public_key"))}, Issuer: rcStr(rcGet(e, "issuer")), Audience: rcStr(rcGet(e, "audience")), InvocationID: rcStr(rcGet(e, "invocation_id")), Operation: rcStr(rcGet(e, "operation")), CastArguments: rcGet(e, "cast_arguments"), ArtifactDigest: rcHash(rcGet(e, "artifact_digest")), ArtifactFormat: rcStr(rcGet(e, "artifact_format")), EvaluationTime: rcInt(rcGet(e, "evaluation_time")), ClockSkew: rcInt(rcGet(e, "clock_skew")), ProofMaxAge: rcInt(rcGet(e, "proof_max_age")), Nonce: nonce}
	digest, err := ArtifactDigest(rcB64(rcGet(a, "artifact_base64url")), nil)
	if err != nil || digest != expected.ArtifactDigest {
		t.Fatal("actual public artifact control", err)
	}
	facts, err := CheckDetachedArtifactEnvelope(Credentials{Grant: rcStr(rcGet(a, "grant_compact")), Proof: rcStr(rcGet(a, "proof_compact"))}, expected)
	if err != nil {
		t.Fatal("actual corpus arrival verification", err)
	}
	reference, block := rcNative("ArtifactFacts", rcObj(rcGet(a, "facts")), rcStr(rcGet(a, "id")), "facts")
	if block != nil || facts != reference.Interface().(ArtifactFacts) {
		t.Fatal("all18 independent actual facts disagree")
	}
	return facts
}
func TestIngestionOfficialKnownAnswers(t *testing.T) {
	snapshot := rcSnapshotFor(t)
	root := ingestionCorpusPath
	raw, e := os.ReadFile(filepath.Join(root, "index.json"))
	if e != nil {
		t.Fatal(e)
	}
	indexHash := sha256.Sum256(raw)
	if hex.EncodeToString(indexHash[:]) != ingestionCorpusPin {
		t.Fatal("corpus index pin")
	}
	index := rcObj(rcRead(filepath.Join(root, "index.json")))
	arrivals := map[string]Obj{}
	cases, controls, relations := []Obj{}, []Obj{}, []Obj{}
	seen := map[string]bool{}
	for _, v := range rcArr(rcGet(index, "files")) {
		entry := rcObj(v)
		name := rcStr(rcGet(entry, "path"))
		if seen[name] || filepath.Base(name) != name {
			t.Fatal("corpus closed filenames")
		}
		seen[name] = true
		data, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || len(data) != int(rcInt(rcGet(entry, "bytes"))) {
			t.Fatal("corpus file length")
		}
		hash := sha256.Sum256(data)
		if hex.EncodeToString(hash[:]) != rcStr(rcGet(entry, "sha256")) {
			t.Fatal("corpus file hash")
		}
		for _, value := range rcArr(rcRead(filepath.Join(root, name))) {
			row := rcObj(value)
			switch {
			case strings.HasPrefix(name, "arrivals-"):
				id := rcStr(rcGet(row, "id"))
				if arrivals[id] != nil {
					t.Fatal("arrival duplicate")
				}
				arrivals[id] = row
			case strings.HasPrefix(name, "ingestion-cases-"):
				cases = append(cases, row)
			case name == "encoder-controls-1.json":
				controls = append(controls, row)
			case name == "ingestion-relations.json":
				relations = append(relations, row)
			case strings.HasPrefix(name, "recovery-cases-") || name == "relations.json":
			default:
				t.Fatal("unknown corpus filename")
			}
		}
	}
	if len(seen) != 29 || len(arrivals) != 31 || len(cases) != 278 || len(controls) != 17 || len(relations) != 37 {
		t.Fatal("corpus census")
	}
	if len(snapshot.facts) != 31 {
		t.Fatal("31 actual verified arrivals required")
	}
	results := map[string][32]byte{}
	valid := 0
	verifiedRows, constructedRows := 0, 0
	verifiedContexts := map[string]bool{}
	for id := range snapshot.facts {
		verifiedContexts[id+"|{}"] = true
	}
	recipeCases := 0
	for _, row := range cases {
		expected := rcObj(rcGet(row, "expected"))
		if rcStr(rcGet(expected, "verdict")) != "valid" {
			continue
		}
		id := rcStr(rcGet(row, "id"))
		input := rcClone(rcGet(row, "input")).(Obj)
		if recipes := rcGet(row, "runtime_recipes"); recipes != nil {
			if len(rcArr(recipes)) > 0 {
				recipeCases++
			}
			for _, v := range rcArr(recipes) {
				m := rcObj(v)
				if rcStr(rcGet(m, "kind")) != "text_repeat" {
					t.Fatal("unhandled positive recipe")
				}
				value := Str(strings.Repeat(rcStr(rcGet(m, "unit")), int(rcInt(rcGet(m, "count")))))
				input = rcReplace(input, rcArr(rcGet(m, "path")), value).(Obj)
			}
		}
		native, block := rcNative("ArtifactFacts", rcObj(rcGet(input, "facts")), id, "facts")
		if block != nil {
			t.Fatal("positive facts cannot be constructed", id)
		}
		facts := native.Interface().(ArtifactFacts)
		record := rcObj(rcGet(input, "record"))
		retained := rcObj(rcGet(record, "retention"))
		var retention Retention
		switch rcStr(rcGet(retained, "tag")) {
		case "bytes_digest":
			retention = RetainedBytesDigest{Digest: rcHash(rcGet(retained, "digest"))}
		case "immutable_pointer":
			retention = RetainedPointer{Location: rcStr(rcGet(retained, "location")), Generation: rcStr(rcGet(retained, "generation"))}
		default:
			t.Fatal("positive retention tag")
		}
		r := IngestionRecord{RecordID: rcStr(rcGet(record, "record_id")), EvaluationTime: rcInt(rcGet(record, "evaluation_time")), Retention: retention}
		overrides := map[string]int{}
		for _, m := range rcObj(rcGet(input, "bounds")) {
			overrides[m.Key] = int(rcInt(m.Val))
		}
		bounds, e := BoundsNew(overrides)
		if e != nil {
			t.Fatal("positive bounds", id, e)
		}
		provenance := rcObj(rcGet(row, "facts_provenance"))
		if rcStr(rcGet(provenance, "kind")) == "verified_arrival" {
			verifiedRows++
			overrides := Obj{}
			if value := rcGet(provenance, "expected_overrides"); value != nil {
				overrides = rcObj(value)
			}
			arrivalID := rcStr(rcGet(provenance, "arrival_id"))
			verified := snapshot.facts[arrivalID]
			if len(overrides) > 0 {
				verified = icVerifyArrival(t, arrivals[arrivalID], overrides)
				encoded, e := JcsEncode(overrides, nil)
				if e != nil {
					t.Fatal("verification context identity", e)
				}
				verifiedContexts[arrivalID+"|"+string(encoded)] = true
			}
			if verified != facts {
				t.Fatal("verified provenance mismatch", id)
			}
		} else if rcStr(rcGet(provenance, "kind")) == "constructed_value_contract" {
			constructedRows++
		} else {
			t.Fatal("unknown facts provenance", id)
		}
		got, e := IngestionReferenceDigest(facts, r, &bounds)
		if e != nil {
			t.Fatal("positive KAT", id, e)
		}
		material := rcObj(rcGet(expected, "material"))
		preimage := icChunks(rcGet(material, "preimage_hex_chunks"))
		oracle, want := ingestionOracle(t, facts, r)
		if !bytes.Equal(oracle, preimage) || got != want || sha256.Sum256(preimage) != got || hex.EncodeToString(got[:]) != rcStr(rcGet(material, "digest_hex")) || Base64urlEncode(got[:]) != rcStr(rcGet(material, "digest_base64url")) {
			t.Fatal("complete independent17-frame KAT", id)
		}
		rawDigest := rcArr(rcGet(material, "digest_raw"))
		if len(rawDigest) != 32 {
			t.Fatal("independent raw digest width")
		}
		for i, x := range rawDigest {
			if i >= 32 || rcInt(x) != int64(got[i]) {
				t.Fatal("independent raw32 KAT", id)
			}
		}
		results[id] = got
		valid++
	}
	if valid != 108 || recipeCases != 3 || verifiedRows != 79 || constructedRows != 29 || len(verifiedContexts) != 32 {
		t.Fatal("positive lane count", valid, recipeCases, verifiedRows, constructedRows, len(verifiedContexts))
	}
	for _, relation := range relations {
		left, lok := results[rcStr(rcGet(relation, "left"))]
		right, rok := results[rcStr(rcGet(relation, "right"))]
		if !lok || !rok || (left == right) != (rcStr(rcGet(relation, "relation")) == "equal") {
			t.Fatal("corpus relation")
		}
	}
	for _, control := range controls {
		preimage := icChunks(rcGet(control, "mutated_preimage_hex_chunks"))
		hash := sha256.Sum256(preimage)
		if hex.EncodeToString(hash[:]) != rcStr(rcGet(control, "mutated_digest_hex")) || hash == results[rcStr(rcGet(control, "case_id"))] {
			t.Fatal("independent omitted-fact contrast")
		}
	}
	t.Logf("INGESTION_CORPUS_KAT valid_api=108 verified_rows=79 constructed_rows=29 unique_arrivals=31 verified_contexts=32 relations=37 independent_omission_controls=17 real_positive_recipe_cases=3; malformed-corpus/compiler/constructor execution is a separate lane")
	// The historical overflow allocation remains unexecuted and outside the 278
	// materializable records. No
	// 2**64 allocation, fake buffer/length, or full278SDK verdict claim occurs here.
}
