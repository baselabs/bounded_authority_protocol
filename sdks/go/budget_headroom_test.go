package verifier

import (
	"encoding/json"
	"os"
	"testing"
)

func TestDelegatedBudgetCannotRestoreParentSpent(t *testing.T) {
	raw, err := os.ReadFile("conformance/test_support/budget_link_edges.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Key   string `json:"root_public_key"`
		Cases []struct {
			ID              string `json:"id"`
			ParentAssertion string `json:"parent_assertion"`
			ParentGrant     string `json:"parent_grant"`
			ChildAssertion  string `json:"child_assertion"`
			ChildGrant      string `json:"child_grant"`
			Verify          bool   `json:"verify"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	key, err := Base64urlDecode(corpus.Key)
	if err != nil {
		t.Fatal(err)
	}
	expected := BudgetAssertionExpectedLink{RootKeys: HistoricalKeyChain{{KeyID: "root", PublicKey: key, ValidBeforeUnbounded: true}}, Issuer: "issuer", Audience: "A", ParentMinSeq: 3, ChildMinSeq: 3, Now: 200}
	for _, row := range corpus.Cases {
		link := BudgetAssertionLink{ParentAssertion: row.ParentAssertion, ParentGrant: row.ParentGrant, ChildAssertion: row.ChildAssertion, ChildGrant: row.ChildGrant}
		_, err = VerifyBudgetAssertionLink(link, expected)
		if (err == nil) != row.Verify {
			t.Fatal(row.ID, err)
		}
	}
}
