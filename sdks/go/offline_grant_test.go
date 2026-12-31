package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestOfflineGrantCorpus(t *testing.T) {
	index, e := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/index.json")
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "112ad16803caed765fb6fc23b357c4af62bc75b35057e84090fce82cc315a057" {
		t.Fatal("offline corpus index changed")
	}
	raw, err := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID      string `json:"id"`
		Compact string `json:"compact"`
		Decode  bool   `json:"decode"`
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		_, err := DecodeOfflineGrant(c.Compact, nil)
		if (err == nil) != c.Decode {
			t.Fatal(c.ID, err)
		}
	}
}

func TestOfflineGrantSignatureCorpus(t *testing.T) {
	var profile struct {
		Root  string `json:"root_public_key"`
		Proof string `json:"proof"`
	}
	data, e := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/profile.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(data, &profile); e != nil {
		t.Fatal(e)
	}
	key, e := Base64urlDecode(profile.Root)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		ID      string `json:"id"`
		Compact string `json:"compact"`
		Verify  bool   `json:"verify"`
	}
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	trusted := TrustedIssuer{KeyID: "root", PublicKey: key}
	expected := ExpectedGrant{Issuer: "issuer", Audience: "endpoint", EvaluationTime: 150, ClockSkew: 0}
	for _, c := range cases {
		_, e = VerifyOfflineGrant(c.Compact, trusted, expected)
		if (e == nil) != c.Verify {
			t.Fatal(c.ID, e)
		}
	}
}

func TestOfflineProducerMatchesIndependentBytes(t *testing.T) {
	raw, e := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct{ Compact string }
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	wire := cases[0].Compact
	d, e := DecodeOfflineGrant(wire, nil)
	if e != nil {
		t.Fatal(e)
	}
	g := d.Grant
	input, e := OfflineGrantSigningInput(OfflineGrantInput{Grant: Grant{KeyID: g.KeyID, Issuer: g.Issuer, GrantID: g.GrantID, Audiences: g.Audiences, IssuedAt: g.IssuedAt, NotBefore: g.NotBefore, ExpiresAt: g.ExpiresAt, HolderThumbprint: Base64urlEncode(g.HolderThumbprint[:]), Operations: g.Operations}, Limits: d.Limits}, nil)
	if e != nil {
		t.Fatal(e)
	}
	parts, e := splitCompact(wire, BoundsMaximum())
	if e != nil {
		t.Fatal(e)
	}
	encoded, e := AssembleOfflineGrant(input, parts.Signature, nil)
	if e != nil || encoded != wire {
		t.Fatal("producer exact bytes", e)
	}
}
func TestOfflineEnvelopeBindsExactGrant(t *testing.T) {
	data, e := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/profile.json")
	if e != nil {
		t.Fatal(e)
	}
	var p struct {
		Root  string `json:"root_public_key"`
		Proof string `json:"proof"`
	}
	if e = json.Unmarshal(data, &p); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct{ Compact string }
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	key, e := Base64urlDecode(p.Root)
	if e != nil {
		t.Fatal(e)
	}
	context := ExpectedRequest{TrustedIssuer: TrustedIssuer{KeyID: "root", PublicKey: key}, Issuer: "issuer", Audience: "endpoint", EvaluationTime: 150, Method: "POST", TargetURI: "https://endpoint.example/accept", InvocationID: "00112233-4455-4677-8899-aabbccddeeff", Operation: "accept", CastArguments: Obj{}, ProofMaxAge: 60, Nonce: NonceNotRequired()}
	creds := Credentials{Grant: cases[0].Compact, Proof: p.Proof}
	facts, e := CheckOfflineEnvelope(creds, context)
	if e != nil {
		t.Fatal(e)
	}
	if len(facts.OfflinePath) != 1 || facts.OfflinePath[0].Digest != sha256.Sum256([]byte(creds.Grant)) || facts.OfflinePath[0].Count != 3 || facts.OfflinePath[0].Value != 5000 {
		t.Fatal("direct path")
	}
	if _, e = successor.CheckEnvelope(creds, context); e == nil {
		t.Fatal("ordinary verifier accepted offline grant")
	}
}

func TestOfflineProducerFinalSizes(t *testing.T) {
	raw, err := os.ReadFile("conformance/priv/conformance/application-profiles/offline-grant/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Compact string }
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	d, err := DecodeOfflineGrant(cases[0].Compact, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := d.Grant
	grant := OfflineGrantInput{Grant: Grant{KeyID: g.KeyID, Issuer: g.Issuer, GrantID: g.GrantID, Audiences: g.Audiences, IssuedAt: g.IssuedAt, NotBefore: g.NotBefore, ExpiresAt: g.ExpiresAt, HolderThumbprint: Base64urlEncode(g.HolderThumbprint[:]), Operations: g.Operations}, Limits: d.Limits}
	si, err := OfflineGrantSigningInput(grant, nil)
	if err != nil {
		t.Fatal(err)
	}
	bounds := []Bounds{BoundsMaximum(), BoundsMaximum(), BoundsMaximum()}
	bounds[0].CompactBytes = len(signingInputMessage(si)) + 86
	bounds[1].EncodedSegmentBytes = len(Base64urlEncode(si.Payload)) - 1
	bounds[2].DecodedSegmentBytes = len(si.Payload) - 1
	for i, b := range bounds {
		if _, err = successor.GrantSigningInput(grant.Grant, &b); err != nil {
			t.Fatal("ordinary control", i, err)
		}
		if _, err = OfflineGrantSigningInput(grant, &b); err == nil {
			t.Fatal("oversize signing input", i)
		}
	}
}
