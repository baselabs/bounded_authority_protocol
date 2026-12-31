package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestPermissionAnswerRequestFraming(t *testing.T) {
	r := PermissionAnswerRequest{Operation: "read", CastArguments: Obj{{Key: "n", Val: Int(3)}}, SessionID: "session: opaque"}
	got, err := PermissionAnswerRequestDigest(r, nil)
	if err != nil {
		t.Fatal("request refused")
	}
	p, err := canonicalRequestBytes(r.Operation, r.CastArguments, BoundsMaximum())
	if err != nil {
		t.Fatal("canonical request refused")
	}
	h := sha256.New()
	h.Write([]byte("BAP-PERMISSION-ANSWER\x00REQUEST\x00"))
	for _, piece := range [][]byte{[]byte(r.SessionID), p} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(piece)))
		h.Write(n[:])
		h.Write(piece)
	}
	if string(got[:]) != string(h.Sum(nil)) {
		t.Fatal("request framing mismatch")
	}
	for _, session := range []string{"", "a\x00b", "a\x7fb", "a\u0080b"} {
		r.SessionID = session
		if _, err := PermissionAnswerRequestDigest(r, nil); err != ErrInvalid {
			t.Fatal("invalid session accepted")
		}
	}
}

func TestPermissionAnswerRealSignaturesAndBindings(t *testing.T) {
	_, e, x, _ := permissionFixture(t)
	facts, err := CheckPermissionAnswerEnvelope(e, x)
	if err != nil || facts.Version != 2 {
		t.Fatal("valid answer refused")
	}
	if _, err := CheckPermissionAnswerEnvelope(e, x); err != nil {
		t.Fatal("identical context must reverify")
	}
	decoded, err := DecodePermissionAnswerProof(e.Proof, nil)
	if err != nil || decoded.RequestHash != facts.RequestHash {
		t.Fatal("decode/facts alignment")
	}
	e.SelectedOption = "once"
	if _, err := CheckPermissionAnswerEnvelope(e, x); err != ErrInvalid {
		t.Fatal("outer option substitution")
	}
	e.SelectedOption = "allow"
	x.Request.SessionID = "other"
	if _, err := CheckPermissionAnswerEnvelope(e, x); err != ErrInvalid {
		t.Fatal("session substitution")
	}
	x.Request = permissionFixtureRequest()
	x.AllowedOptions = []string{"allow", "allow"}
	if _, err := CheckPermissionAnswerEnvelope(e, x); err != ErrInvalid {
		t.Fatal("duplicate options")
	}
	if _, err := (Profile{}).DecodeProof(e.Proof, nil); err != ErrInvalid {
		t.Fatal("standard decoder accepted sibling")
	}
}

func TestPermissionAnswerCompleteCorpus(t *testing.T) {
	runPermissionAnswerCorpus(t)
}

func permissionFixture(t *testing.T) (PermissionAnswerProof, PermissionAnswerEnvelope, ExpectedPermissionAnswer, ed25519.PrivateKey) {
	t.Helper()
	ip, is := artifactPair(t)
	hp, hs := artifactPair(t)
	thumb := jwkThumbprintOfKey(hp)
	grant := Grant{KeyID: "issuer", Issuer: "urn:issuer", GrantID: "grant", Audiences: []string{"urn:receiver"}, IssuedAt: 0, NotBefore: 0, ExpiresAt: 2000, HolderThumbprint: Base64urlEncode(thumb[:]), Operations: []OperationDef{{Name: "ba.acp.permission.approve", Selectors: []Value{Obj{{Key: "kind", Val: Str("all")}}}}}}
	gi, err := (Profile{}).GrantSigningInput(grant, nil)
	if err != nil {
		t.Fatal("grant refused")
	}
	g := artifactSign(t, gi, is)
	r := PermissionAnswerRequest{Operation: "read", CastArguments: Obj{{Key: "n", Val: Int(3)}}, SessionID: "session: opaque"}
	p := PermissionAnswerProof{HolderPublicKey: hp, GrantCompact: g, ProofID: "proof", InvocationID: "123e4567-e89b-42d3-a456-426614174000", IssuedAt: 1000, Request: r, SelectedOption: "allow"}
	si, err := PermissionAnswerProofSigningInput(p, nil)
	if err != nil {
		t.Fatal("proof producer refused")
	}
	wire, err := AssemblePermissionAnswerCompact(si, ed25519.Sign(hs, signingInputMessage(si)), nil)
	if err != nil {
		t.Fatal("assembly refused")
	}
	e := PermissionAnswerEnvelope{Grant: g, Proof: wire, SelectedOption: "allow"}
	x := ExpectedPermissionAnswer{TrustedIssuer: TrustedIssuer{KeyID: "issuer", PublicKey: ip}, Issuer: "urn:issuer", Audience: "urn:receiver", InvocationID: p.InvocationID, Request: r, AllowedOptions: []string{"allow", "once"}, EvaluationTime: 1000, ProofMaxAge: 300}
	return p, e, x, hs
}

func permissionFixtureRequest() PermissionAnswerRequest {
	return PermissionAnswerRequest{Operation: "read", CastArguments: Obj{{Key: "n", Val: Int(3)}}, SessionID: "session: opaque"}
}

func TestPermissionAnswerGeneratedIdentity(t *testing.T) {
	for n := -30; n <= 30; n++ {
		a := PermissionAnswerRequest{Operation: "read", CastArguments: Obj{{Key: "n", Val: Int(n)}, {Key: "z", Val: Float(-0.0)}}, SessionID: "session"}
		b := a
		b.CastArguments = Obj{{Key: "z", Val: Float(0.0)}, {Key: "n", Val: Int(n)}}
		c := a
		c.CastArguments = Obj{{Key: "n", Val: Float(n)}, {Key: "z", Val: Float(0.0)}}
		ad, ae := PermissionAnswerRequestDigest(a, nil)
		bd, be := PermissionAnswerRequestDigest(b, nil)
		cd, ce := PermissionAnswerRequestDigest(c, nil)
		if ae != nil || be != nil || ce != nil || ad != bd || ad == cd {
			t.Fatal("typed identity relation")
		}
		canonical := []byte(`["read",["object",{"n":["integer",` + strconv.Itoa(n) + `],"z":["float",0]}]]`)
		h := sha256.New()
		h.Write([]byte("BAP-PERMISSION-ANSWER\x00REQUEST\x00"))
		for _, piece := range [][]byte{[]byte("session"), canonical} {
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(piece)))
			h.Write(size[:])
			h.Write(piece)
		}
		if string(ad[:]) != string(h.Sum(nil)) {
			t.Fatal("independent generated framing")
		}
	}
}

func TestPermissionAnswerStrictCorpusControls(t *testing.T) {
	p, e, x, holder := permissionFixture(t)
	si, err := PermissionAnswerProofSigningInput(p, nil)
	if err != nil {
		t.Fatal("strict control producer")
	}
	type row struct {
		ID, Rule string
		Expected struct{ Verdict string }
		Input    struct {
			PublicKey string `json:"public_key"`
			Signature string
		}
		Construction struct{ Signature string }
	}
	read := func(name string) []row {
		data, err := os.ReadFile("conformance/priv/conformance/strict-ed25519/cases/" + name + ".json")
		if err != nil {
			t.Fatal("strict corpus missing")
		}
		var d struct{ Cases []row }
		permissionRead(t, data, &d)
		return d.Cases
	}
	total := 0
	for _, c := range read("key-acceptance/acceptable-public-key") {
		if c.Expected.Verdict != "invalid" {
			continue
		}
		total++
		key := permissionRaw(t, c.Input.PublicKey)
		proof := p
		proof.HolderPublicKey = key
		if _, err := PermissionAnswerProofSigningInput(proof, nil); err != ErrInvalid {
			t.Fatal(c.ID + " producer")
		}
		var header map[string]any
		permissionRead(t, si.Protected, &header)
		header["jwk"].(map[string]any)["x"] = c.Input.PublicKey
		encoded, err := json.Marshal(header)
		if err != nil {
			t.Fatal("control header")
		}
		message := Base64urlEncode(encoded) + "." + Base64urlEncode(si.Payload)
		token := message + "." + Base64urlEncode(ed25519.Sign(holder, []byte(message)))
		if _, err := DecodePermissionAnswerProof(token, nil); err != ErrInvalid {
			t.Fatal(c.ID + " decoder")
		}
		envelope := e
		envelope.Proof = token
		if _, err := CheckPermissionAnswerEnvelope(envelope, x); err != ErrInvalid {
			t.Fatal(c.ID + " envelope")
		}
		expected := x
		expected.TrustedIssuer.PublicKey = key
		if _, err := CheckPermissionAnswerEnvelope(e, expected); err != ErrInvalid {
			t.Fatal(c.ID + " trusted key")
		}
	}
	if total != 52 {
		t.Fatal("key control census")
	}
	total = 0
	for _, c := range read("primitive/verify-strict") {
		label := c.Construction.Signature
		selected := label == "zero" || label == "key-holder-identity-r" || label == "key-holder-order8-r" || label == "identity-r-s-l" || label == "s-2^256-1"
		for _, prefix := range []string{"noncanonical-r", "key-holder-noncanonical-r", "key-holder-small-r", "s-plus-"} {
			selected = selected || strings.HasPrefix(label, prefix)
		}
		if !selected {
			continue
		}
		total++
		signature := permissionRaw(t, c.Input.Signature)
		if _, err := AssemblePermissionAnswerCompact(si, signature, nil); err != ErrInvalid {
			t.Fatal(c.ID + " assembler")
		}
		envelope := e
		envelope.Proof = string(signingInputMessage(si)) + "." + Base64urlEncode(signature)
		if _, err := CheckPermissionAnswerEnvelope(envelope, x); err != ErrInvalid {
			t.Fatal(c.ID + " verifier")
		}
	}
	if total != 52 {
		t.Fatal("signature control census")
	}
}

func TestPermissionAnswerRedactedValuesAndFields(t *testing.T) {
	for _, value := range []interface{ String() string }{PermissionAnswerRequest{}, PermissionAnswerEnvelope{}, PermissionAnswerProof{}, ExpectedPermissionAnswer{}, PermissionAnswerFacts{}, PermissionAnswerDecodedProof{}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(format, value) != value.String() {
				t.Fatal("value rendering must be fixed and redacted")
			}
		}
	}
	if reflect.TypeOf(PermissionAnswerFacts{}).NumField() != 20 || reflect.TypeOf(PermissionAnswerDecodedProof{}).NumField() != 11 {
		t.Fatal("facts/decoder field census")
	}
}
