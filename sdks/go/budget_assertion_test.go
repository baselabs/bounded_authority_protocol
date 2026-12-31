package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestBudgetAssertionSurface(t *testing.T) {
	if _, e := DecodeBudgetAssertion("bad", nil); e == nil {
		t.Fatal("invalid accepted")
	}
}
func TestBudgetAssertionCorpus(t *testing.T) {
	folder := "conformance/priv/conformance/attestation-profiles/budget-assertion/"
	index, e := os.ReadFile(folder + "index.json")
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "e8d1e8edacfee2ec98b21d842a41392ffa32dee7fa81eac29f45a92c35bd6640" {
		t.Fatal("corpus index changed")
	}
	raw, e := os.ReadFile(folder + "cases.json")
	if e != nil {
		t.Fatal(e)
	}
	type key struct {
		KeyID  string          `json:"key_id"`
		Public string          `json:"public_key"`
		From   int64           `json:"valid_from"`
		Before json.RawMessage `json:"valid_before"`
	}
	var cases []struct {
		ID             string `json:"id"`
		Compact        string `json:"compact"`
		Grant          string `json:"grant"`
		Decode, Verify bool
		Roots          []key                      `json:"root_keys"`
		Overrides      map[string]json.RawMessage `json:"expected_overrides"`
	}
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		expected := BudgetAssertionExpected{Issuer: "issuer", Audience: "A", MinSeq: 3, Now: 150}
		for k, v := range c.Overrides {
			switch k {
			case "issuer":
				e = json.Unmarshal(v, &expected.Issuer)
			case "audience":
				e = json.Unmarshal(v, &expected.Audience)
			case "min_seq":
				e = json.Unmarshal(v, &expected.MinSeq)
			case "now":
				e = json.Unmarshal(v, &expected.Now)
			}
			if e != nil {
				t.Fatal(e)
			}
		}
		for _, k := range c.Roots {
			public, e := Base64urlDecode(k.Public)
			if e != nil {
				t.Fatal(e)
			}
			root := HistoricalPublicKey{KeyID: k.KeyID, PublicKey: public, ValidFrom: k.From}
			if string(k.Before) == "\"unbounded\"" {
				root.ValidBeforeUnbounded = true
			} else {
				if e = json.Unmarshal(k.Before, &root.ValidBefore); e != nil {
					t.Fatal(e)
				}
			}
			expected.RootKeys = append(expected.RootKeys, root)
		}
		if _, e := DecodeBudgetWindow(c.Compact, nil); e == nil {
			t.Fatal(c.ID, "budget window accepted assertion")
		}
		d, e := DecodeBudgetAssertion(c.Compact, nil)
		if (e == nil) != c.Decode {
			t.Fatal(c.ID, "decode", e)
		}
		f, e := VerifyBudgetAssertion(c.Compact, c.Grant, expected)
		if (e == nil) != c.Verify {
			t.Fatal(c.ID, "verify", e)
		}
		if e == nil {
			available := d.Cap - d.Spent
			n, e := BudgetAssertionHeadroom(c.Compact, f, available)
			if e != nil || n != 0 {
				t.Fatal(c.ID, "headroom", e)
			}
			if _, e = BudgetAssertionHeadroom(c.Compact, f, available+1); e != ErrExceeded {
				t.Fatal(c.ID, "exceeded", e)
			}
		}
		if c.ID == "valid" {
			for _, name := range []string{"compact_bytes", "anchor_bytes", "json_bytes", "decoded_segment_bytes", "encoded_segment_bytes"} {
				b, e := BoundsNew(map[string]int{name: 1})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = BudgetAssertionSigningInput(d.BudgetAssertion, &b); e == nil {
					t.Fatal(name, "producer ignored bound")
				}
			}
			si, e := BudgetAssertionSigningInput(d.BudgetAssertion, nil)
			if e != nil {
				t.Fatal(e)
			}
			parts, e := splitCompact(c.Compact, BoundsMaximum())
			if e != nil {
				t.Fatal(e)
			}
			wire, e := AssembleBudgetAssertion(si, parts.Signature, nil)
			if e != nil || wire != c.Compact {
				t.Fatal("producer exact bytes", e)
			}
		}
	}
}
