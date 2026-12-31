package conformance

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	v "github.com/baselabs/bounded_authority_protocol_go"
	"os"
	"slices"
	"testing"
)

func TestOfflineChainCorpus(t *testing.T) {
	folder := "priv/conformance/application-profiles/offline-chain/"
	index, e := os.ReadFile(folder + "index.json")
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "1daa107f2dd8e959a508925e78c555b1a689f5989c696264f6d3a792111dbe33" {
		t.Fatal("corpus index changed")
	}
	raw, e := os.ReadFile(folder + "cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []corpusCase
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		obj, keys, expected := offlineExportInput(t, c)
		facts, count, e := v.VerifyOfflineAnchoredExport(obj, keys, expected)
		var verdict string
		if e2 := json.Unmarshal(c.Expected["verdict"], &verdict); e2 != nil {
			t.Fatal(e2)
		}
		if (e == nil) != (verdict == "valid") {
			t.Fatal(c.ID, e)
		}
		counted, n, e2 := v.CountOfflineEntries(obj, keys, nil)
		if (e2 == nil) != (e == nil) {
			t.Fatal(c.ID, "count verifier", e2)
		}
		if e == nil {
			var want int64
			if e = json.Unmarshal(c.Expected["offline_count"], &want); e != nil {
				t.Fatal(e)
			}
			if count != want || n != want || !factsEqual(facts, counted) {
				t.Fatal(c.ID, "facts/count")
			}
			_, strict := v.VerifyAnchoredExport(obj, keys, expected)
			if (strict == nil) != (want == 0) {
				t.Fatal(c.ID, "strict route")
			}
		}
	}
}
func factsEqual(a, b v.AnchoredExportFacts) bool {
	return a.Version() == b.Version() &&
		a.ChainID() == b.ChainID() &&
		a.FirstSequence() == b.FirstSequence() &&
		a.LastSequence() == b.LastSequence() &&
		a.RowCount() == b.RowCount() &&
		a.TransitionCount() == b.TransitionCount() &&
		a.ChunkCount() == b.ChunkCount() &&
		a.ByteCount() == b.ByteCount() &&
		a.Digest() == b.Digest() &&
		a.Trust() == b.Trust() &&
		a.Authorization() == b.Authorization() &&
		slices.Equal(a.Checks(), b.Checks())
}

func offlineExportInput(t *testing.T, c corpusCase) (v.ArchivedObject, v.HistoricalKeyChain, v.ExpectedAnchoredExport) {
	var rawChunks []string
	if e := json.Unmarshal(c.Input["chunks"], &rawChunks); e != nil {
		t.Fatal(e)
	}
	chunks := make([][]byte, 0, len(rawChunks))
	for _, raw := range rawChunks {
		chunks = append(chunks, decodeB64(t, c, raw))
	}
	var rawKeys []map[string]json.RawMessage
	if e := json.Unmarshal(c.Input["keys"], &rawKeys); e != nil {
		t.Fatal(e)
	}
	keys := make(v.HistoricalKeyChain, 0, len(rawKeys))
	for _, key := range rawKeys {
		public, e := v.Base64urlDecode(rawString(t, key, "public_key"))
		if e != nil {
			t.Fatal(e)
		}
		k := v.HistoricalPublicKey{KeyID: rawString(t, key, "key_id"), PublicKey: public, ValidFrom: rawInt(t, key, "valid_from")}
		if string(key["valid_before"]) == "\"unbounded\"" {
			k.ValidBeforeUnbounded = true
		} else {
			k.ValidBefore = rawInt(t, key, "valid_before")
		}
		keys = append(keys, k)
	}
	return v.ArchivedObject{Chunks: chunks, Version: rawString(t, c.Input, "version")}, keys, expectedExport(t, subObject(t, c.Input, "expected"))
}
