package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestDelegationCorpus(t *testing.T) {
	index, _ := os.ReadFile("conformance/priv/conformance/application-profiles/delegated-grant/index.json")
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "6c2d53a00840f362aea7b574ddeb3030b0c52aa8d3b735b7c5e4eb1a719dd7cf" {
		t.Fatal("index")
	}
	folder := "conformance/priv/conformance/application-profiles/delegated-grant/"
	raw, e := os.ReadFile(folder + "profile.json")
	if e != nil {
		t.Fatal(e)
	}
	var p struct {
		Key string `json:"root_public_key"`
	}
	if json.Unmarshal(raw, &p) != nil {
		t.Fatal("profile")
	}
	key, e := Base64urlDecode(p.Key)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile(folder + "decode.json")
	if e != nil {
		t.Fatal(e)
	}
	var dec []struct {
		ID, Compact string
		Decode      bool
	}
	if json.Unmarshal(raw, &dec) != nil {
		t.Fatal("decode")
	}
	for _, c := range dec {
		_, e := DecodeDelegatedGrant(c.Compact, nil)
		if (e == nil) != c.Decode {
			t.Fatal(c.ID, e)
		}
	}
	raw, e = os.ReadFile(folder + "cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		ID        string
		Grants    []string
		Assertion string `json:"withdrawal_assertion"`
		Content   string `json:"withdrawal_content"`
		Proof     string
		Verify    bool
		Overrides map[string]int `json:"expected_overrides"`
	}
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("cases")
	}
	for _, c := range cases {
		content, e := Base64urlDecode(c.Content)
		if e != nil {
			t.Fatal(e)
		}
		chain := DelegationChain{c.Grants, c.Assertion, content}
		max := 2
		if n, ok := c.Overrides["max_depth"]; ok {
			max = n
		}
		expected := ExpectedDelegation{RootKeys: HistoricalKeyChain{{KeyID: "root", PublicKey: key, ValidFrom: 0, ValidBeforeUnbounded: true}}, Issuer: "issuer", Audience: "A", MaxDepth: max, MaxWithdrawalAge: 120, EvaluationTime: 200, ClockSkew: 0}
		facts, e := CheckDelegationChain(chain, expected)
		if (e == nil) != c.Verify {
			t.Fatal(c.ID, e)
		}
		if c.Verify {
			if facts.RootDigest != sha256.Sum256([]byte(c.Grants[0])) {
				t.Fatal(c.ID, "root counting key")
			}
			if c.ID == "offline-depth-one" || c.ID == "depth-two" {
				if len(facts.OfflinePath) != len(chain.Grants) {
					t.Fatal(c.ID, "path length")
				}
				for i, entry := range facts.OfflinePath {
					if entry.Digest != sha256.Sum256([]byte(chain.Grants[i])) || entry.Count != 3 || entry.Value != 5000 {
						t.Fatal(c.ID, "path entry")
					}
				}
			}
			if c.ID == "online-depth-one" && facts.OfflinePath != nil {
				t.Fatal(c.ID, "online path")
			}

			_, e = CheckDelegationEnvelope(chain, c.Proof, expected, ExpectedDelegationLeaf{Method: "POST", TargetURI: "https://endpoint.example/accept", InvocationID: "123e4567-e89b-42d3-a456-426614174000", Operation: "accept", CastArguments: Obj{{"amount", Int(10)}}, ProofMaxAge: 60})
			if e != nil {
				t.Fatal(c.ID, e)
			}
		}
	}
}

func TestDelegationBudgetLinks(t *testing.T) {
	folder := "conformance/priv/conformance/application-profiles/delegated-grant/"
	raw, _ := os.ReadFile(folder + "profile.json")
	var p struct {
		Key string `json:"root_public_key"`
	}
	if json.Unmarshal(raw, &p) != nil {
		t.Fatal("profile")
	}
	key, _ := Base64urlDecode(p.Key)
	raw, _ = os.ReadFile(folder + "budget-links.json")
	var cases []struct {
		ID              string
		ParentAssertion string `json:"parent_assertion"`
		ParentGrant     string `json:"parent_grant"`
		ChildAssertion  string `json:"child_assertion"`
		ChildGrant      string `json:"child_grant"`
		Verify          bool
		Overrides       map[string]int64 `json:"expected_overrides"`
	}
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("cases")
	}
	for _, c := range cases {
		floor := int64(3)
		if n, ok := c.Overrides["child_min_seq"]; ok {
			floor = n
		}
		_, e := VerifyBudgetAssertionLink(BudgetAssertionLink{c.ParentAssertion, c.ParentGrant, c.ChildAssertion, c.ChildGrant}, BudgetAssertionExpectedLink{RootKeys: HistoricalKeyChain{{KeyID: "root", PublicKey: key, ValidFrom: 0, ValidBeforeUnbounded: true}}, Issuer: "issuer", Audience: "A", ParentMinSeq: 3, ChildMinSeq: floor, Now: 200})
		if (e == nil) != c.Verify {
			t.Fatal(c.ID, e)
		}
	}
}

func TestDelegatedProducerBytes(t *testing.T) {
	raw, e := os.ReadFile("conformance/priv/conformance/application-profiles/delegated-grant/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct{ Grants []string }
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("corpus")
	}
	wire := cases[0].Grants[1]
	d, e := DecodeDelegatedGrant(wire, nil)
	if e != nil {
		t.Fatal(e)
	}
	parts, e := splitCompact(wire, BoundsMaximum())
	if e != nil {
		t.Fatal(e)
	}
	v, e := JsonDecode(parts.Payload, nil)
	if e != nil {
		t.Fatal(e)
	}
	o := v.(Obj)
	operations := delegationField(o, "operations").(Arr)
	defs := []OperationDef{}
	for _, v := range operations {
		op := v.(Obj)
		defs = append(defs, OperationDef{Name: string(delegationField(op, "name").(Str)), Selectors: delegationField(op, "selectors").(Arr)})
	}
	g := d.Grant
	grant := DelegatedGrant{ParentCompact: cases[0].Grants[0], SignerPublicKey: d.SignerPublicKey, Grant: Grant{KeyID: g.KeyID, Issuer: g.Issuer, GrantID: g.GrantID, Audiences: g.Audiences, IssuedAt: g.IssuedAt, NotBefore: g.NotBefore, ExpiresAt: g.ExpiresAt, HolderThumbprint: Base64urlEncode(g.HolderThumbprint[:]), Operations: defs}, Depth: d.Depth}
	input, e := DelegatedGrantSigningInput(grant, nil)
	if e != nil {
		t.Fatal(e)
	}
	assembled, e := AssembleDelegatedGrant(input, parts.Signature, nil)
	if e != nil || assembled != wire {
		t.Fatal("producer equality", e)
	}
	if _, e = AssembleDelegatedGrant(input, make([]byte, 64), nil); e == nil {
		t.Fatal("signature gate")
	}
	bounds := []Bounds{BoundsMaximum(), BoundsMaximum(), BoundsMaximum()}
	bounds[0].CompactBytes = len(signingInputMessage(input)) + 86
	bounds[1].EncodedSegmentBytes = len(Base64urlEncode(input.Payload)) - 1
	bounds[2].DecodedSegmentBytes = len(input.Payload) - 1
	for i, b := range bounds {
		if _, err := successor.GrantSigningInput(grant.Grant, &b); err != nil {
			t.Fatal("ordinary control", i, err)
		}
		if _, err := DelegatedGrantSigningInput(grant, &b); err == nil {
			t.Fatal("oversize delegated input", i)
		}
	}

}

func TestDelegationSelectorNumericTags(t *testing.T) {
	raw, err := os.ReadFile("conformance/test_support/delegation_guard_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID        string
		Key       string `json:"root_public_key"`
		Grants    []string
		Assertion string `json:"withdrawal_assertion"`
		Content   string `json:"withdrawal_content"`
		Verify    bool
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, c := range rows {
		key, err := Base64urlDecode(c.Key)
		if err != nil {
			t.Fatal(err)
		}
		content, err := Base64urlDecode(c.Content)
		if err != nil {
			t.Fatal(err)
		}
		expected := ExpectedDelegation{RootKeys: HistoricalKeyChain{{KeyID: "root", PublicKey: key, ValidFrom: 0, ValidBeforeUnbounded: true}}, Issuer: "issuer", Audience: "A", MaxDepth: 2, MaxWithdrawalAge: 120, EvaluationTime: 200}
		_, err = CheckDelegationChain(DelegationChain{c.Grants, c.Assertion, content}, expected)
		if (err == nil) != c.Verify {
			t.Fatal(c.ID, err)
		}
	}
}
