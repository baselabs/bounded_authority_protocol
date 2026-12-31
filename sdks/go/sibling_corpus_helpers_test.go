package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Shared, schema-light helpers for the signed-response and budget-window corpora.

func siblingRoot(name string) string {
	return filepath.Join("conformance", "priv", "conformance", "attestation-profiles", name, "v1")
}

func siblingRead(t *testing.T, root, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func siblingJSON(t *testing.T, root, name string) any {
	t.Helper()
	var out any
	if err := json.Unmarshal(siblingRead(t, root, name), &out); err != nil {
		t.Fatalf("invalid JSON %s: %v", name, err)
	}
	return out
}

func siblingCases(t *testing.T, root string, names ...string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, name := range names {
		for _, item := range siblingJSON(t, root, name).([]any) {
			out = append(out, item.(map[string]any))
		}
	}
	return out
}

func siblingIndex(t *testing.T, root, wantSHA string) map[string]any {
	t.Helper()
	raw := siblingRead(t, root, "index.json")
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != wantSHA {
		t.Fatalf("corpus index sha256 %x, want %s", sum, wantSHA)
	}
	var index map[string]any
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	for _, entry := range index["files"].([]any) {
		e := entry.(map[string]any)
		fileSum := sha256.Sum256(siblingRead(t, root, e["path"].(string)))
		if hex.EncodeToString(fileSum[:]) != e["sha256"].(string) {
			t.Fatalf("file %s hash mismatch", e["path"])
		}
	}
	return index
}

func siblingBounds(c map[string]any) (Bounds, error) {
	overrides := map[string]int{}
	if raw, ok := c["bounds"].(map[string]any); ok {
		for k, v := range raw {
			overrides[k] = int(v.(float64))
		}
	}
	return BoundsNew(overrides)
}

func siblingB64(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := Base64urlDecode(s)
	if err != nil {
		t.Fatalf("corpus base64url %q: %v", s, err)
	}
	return raw
}

func siblingDigest(t *testing.T, s string) [32]byte {
	t.Helper()
	var out [32]byte
	copy(out[:], siblingB64(t, s))
	return out
}

// siblingInt reads an integral JSON number exactly; json.Number keeps the lexeme.
func siblingInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	}
	return 0, false
}

func siblingKey(t *testing.T, keys map[string]any, name string, overrides map[string]any, prefix string) HistoricalPublicKey {
	t.Helper()
	if name == "" {
		name = "primary"
	}
	key := keys[name].(map[string]any)
	get := func(field string) any {
		if v, ok := overrides[prefix+field]; ok {
			return v
		}
		return key[field]
	}
	out := HistoricalPublicKey{KeyID: get("key_id").(string), PublicKey: siblingB64(t, get("public_key").(string))}
	out.ValidFrom, _ = siblingInt(get("valid_from"))
	if before := get("valid_before"); before == "unbounded" {
		out.ValidBeforeUnbounded = true
	} else {
		out.ValidBefore, _ = siblingInt(before)
	}
	return out
}

// siblingUseNumber re-reads a corpus file keeping exact integer lexemes (values up
// to 2^53 - 1 lose nothing in float64, but json.Number states the intent).
func siblingUseNumber(t *testing.T, root, name string) any {
	t.Helper()
	dec := json.NewDecoder(bytesReader(siblingRead(t, root, name)))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}
