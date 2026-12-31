package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestConsumptionRecordCorpus(t *testing.T) {
	index, _ := os.ReadFile("conformance/priv/conformance/application-profiles/consumption-record/index.json")
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "cbf55444d0ece83365a2f4547c25a81d5d29d00005ac8c74ded23edaf7b54e34" {
		t.Fatal("index")
	}
	raw, e := os.ReadFile("conformance/priv/conformance/application-profiles/consumption-record/profile.json")
	if e != nil {
		t.Fatal(e)
	}
	var p struct {
		Public string `json:"public_key"`
	}
	if e = json.Unmarshal(raw, &p); e != nil {
		t.Fatal(e)
	}
	key, e := Base64urlDecode(p.Public)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile("conformance/priv/conformance/application-profiles/consumption-record/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		ID, Grant, Proof, Artifact string
		Record                     map[string]any
		Decode, Check              bool
	}
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		r := ConsumptionRecord{Amount: int64(c.Record["amount"].(float64)), Unit: c.Record["unit"].(string), Endpoint: c.Record["endpoint"].(string), EventTime: int64(c.Record["event_time"].(float64)), GrantID: c.Record["grant_id"].(string), InvocationID: c.Record["invocation_id"].(string), Operation: c.Record["operation"].(string), Sequence: int64(c.Record["sequence"].(float64))}
		_, e := DecodeConsumptionRecord([]byte(c.Artifact), nil)
		if (e == nil) != c.Decode {
			t.Fatal(c.ID, e)
		}
		_, e = CheckConsumptionRecord(Credentials{Grant: c.Grant, Proof: c.Proof}, []byte(c.Artifact), ExpectedConsumptionRecord{Record: r, TrustedIssuer: TrustedIssuer{KeyID: "root", PublicKey: key}, Issuer: "issuer", Audience: "A", CastArguments: Obj{}, EvaluationTime: 150, ClockSkew: 0, ProofMaxAge: 60, Nonce: NonceMode{}})
		if (e == nil) != c.Check {
			t.Fatal(c.ID, e)
		}
	}
}
