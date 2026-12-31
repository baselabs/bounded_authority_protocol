package verifier

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func artifactPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	p, s, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return p, s
}
func artifactSign(t *testing.T, si SigningInput, key ed25519.PrivateKey) string {
	t.Helper()
	return Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(ed25519.Sign(key, signingInputMessage(si)))
}
func artifactFixture(t *testing.T) (Credentials, ExpectedArtifact, DetachedArtifactProof, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	ip, is := artifactPair(t)
	hp, hs := artifactPair(t)
	thumb := jwkThumbprintOfKey(hp)
	g := Grant{KeyID: "issuer-key", Issuer: "issuer", GrantID: "grant", Audiences: []string{"receiver"}, IssuedAt: 900, NotBefore: 900, ExpiresAt: 1100, HolderThumbprint: Base64urlEncode(thumb[:]), Operations: []OperationDef{{Name: "ingest", Selectors: []Value{Obj{{Key: "kind", Val: Str("all")}}}}}}
	gi, err := (Profile{}).GrantSigningInput(g, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant := artifactSign(t, gi, is)
	digest, err := ArtifactDigest([]byte("actual received artifact"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := DetachedArtifactProof{HolderPublicKey: hp, ProofID: "proof", InvocationID: "550e8400-e29b-41d4-a716-446655440000", Operation: "ingest", IssuedAt: 1000, GrantCompact: grant, CastArguments: Obj{{Key: "amount", Val: Int(3)}}, ArtifactDigest: digest, ArtifactFormat: "exact-message"}
	si, err := DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := ExpectedArtifact{TrustedIssuer: TrustedIssuer{KeyID: g.KeyID, PublicKey: ip}, Issuer: g.Issuer, Audience: "receiver", EvaluationTime: 1000, InvocationID: p.InvocationID, Operation: p.Operation, CastArguments: p.CastArguments, ProofMaxAge: 300, ArtifactDigest: digest, ArtifactFormat: p.ArtifactFormat}
	return Credentials{Grant: grant, Proof: artifactSign(t, si, hs)}, e, p, is, hs
}
func artifactReplace(t *testing.T, compact string, header bool, field string, value Value, key ed25519.PrivateKey) string {
	t.Helper()
	s := strings.Split(compact, ".")
	part := 1
	if header {
		part = 0
	}
	raw, err := Base64urlDecode(s[part])
	if err != nil {
		t.Fatal(err)
	}
	v, err := JsonDecode(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	o := v.(Obj)
	found := false
	for i := range o {
		if o[i].Key == field {
			o[i].Val = value
			found = true
		}
	}
	if !found {
		o = append(o, Member{Key: field, Val: value})
	}
	raw, err = JcsEncode(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	s[part] = Base64urlEncode(raw)
	msg := s[0] + "." + s[1]
	return msg + "." + Base64urlEncode(ed25519.Sign(key, []byte(msg)))
}
func TestArtifactDigestBoundedStreaming(t *testing.T) {
	for _, n := range []int{1, 1073741824} {
		b, e := BoundsNew(map[string]int{"artifact_bytes": n})
		if e != nil || b.ArtifactBytes != n {
			t.Fatalf("bound %d: %v", n, e)
		}
	}
	for _, n := range []int{0, 1073741825} {
		if _, e := BoundsNew(map[string]int{"artifact_bytes": n}); e != ErrInvalid {
			t.Fatalf("bound %d accepted", n)
		}
	}
	b, _ := BoundsNew(map[string]int{"artifact_bytes": 31})
	body := []byte("0123456789012345678901234567890")
	want := sha256.Sum256(append([]byte("BAP-ARTIFACT-PROOF\x00ARTIFACT\x00"), body...))
	got, e := ArtifactDigest(body, &b)
	if e != nil || got != want {
		t.Fatal("digest domain mismatch")
	}
	for _, size := range []int{1, 7, len(body)} {
		d, e := NewArtifactDigester(&b)
		if e != nil {
			t.Fatal(e)
		}
		if n, e := d.Write(nil); e != nil || n != 0 {
			t.Fatal("empty chunk")
		}
		for i := 0; i < len(body); i += size {
			j := i + size
			if j > len(body) {
				j = len(body)
			}
			if n, e := d.Write(body[i:j]); e != nil || n != j-i {
				t.Fatal("stream write")
			}
		}
		a, e := d.Sum()
		if e != nil || a != want {
			t.Fatal("stream digest")
		}
		again, e := d.Sum()
		if e != nil || again != a {
			t.Fatal("non-destructive sum")
		}
	}
	for _, bad := range [][]byte{nil, append(append([]byte{}, body...), 0)} {
		if _, e := ArtifactDigest(bad, &b); e != ErrInvalid {
			t.Fatal("invalid artifact accepted")
		}
	}
	d, _ := NewArtifactDigester(&b)
	if _, e := d.Sum(); e != ErrInvalid {
		t.Fatal("zero total")
	}
	if n, e := d.Write(body); e != nil || n != len(body) {
		t.Fatal("exact bound")
	}
	if n, e := d.Write([]byte{0}); e != ErrInvalid || n != 0 {
		t.Fatal("over-bound write")
	}
	if n, e := d.Write(nil); e != ErrInvalid || n != 0 {
		t.Fatal("refused write did not poison")
	}
	if _, e := d.Sum(); e != ErrInvalid {
		t.Fatal("poisoned sum")
	}
	var zero ArtifactDigester
	if _, e := zero.Sum(); e != ErrInvalid {
		t.Fatal("zero state accepted")
	}
	var absent *ArtifactDigester
	if _, e := absent.Write(nil); e != ErrInvalid {
		t.Fatal("nil state accepted")
	}
	invalid := BoundsMaximum()
	invalid.ArtifactBytes = 0
	if _, e := ArtifactDigest([]byte{1}, &invalid); e != ErrInvalid {
		t.Fatal("invalid bounds")
	}
	if _, e := NewArtifactDigester(&invalid); e != ErrInvalid {
		t.Fatal("invalid stream bounds")
	}
	if _, e := ArtifactDigest([]byte{1}, nil); e != nil {
		t.Fatal("one-byte artifact")
	}
}
func TestDetachedArtifactBindingsAndFacts(t *testing.T) {
	c, e, p, _, hs := artifactFixture(t)
	f, err := CheckDetachedArtifactEnvelope(c, e)
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != 2 || f.Authorization != AuthorizationNotEvaluated || f.ArtifactDigest != p.ArtifactDigest || f.ArtifactFormat != p.ArtifactFormat {
		t.Fatal("facts")
	}
	fields := []string{"Version", "Issuer", "GrantID", "IssuerKeyFingerprint", "HolderThumbprint", "MatchedAudience", "IssuedAt", "NotBefore", "ExpiresAt", "Authorization", "ProofID", "InvocationID", "Operation", "GrantHash", "RequestHash", "ProofIssuedAt", "ArtifactDigest", "ArtifactFormat"}
	typ := reflect.TypeOf(f)
	if typ.NumField() != len(fields) {
		t.Fatal("facts field count")
	}
	for _, n := range fields {
		if _, ok := typ.FieldByName(n); !ok {
			t.Fatalf("missing %s", n)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", f), "actual received artifact") {
		t.Fatal("facts leaked artifact")
	}
	cases := []struct {
		name   string
		change func(*ExpectedArtifact)
	}{
		{"artifact", func(x *ExpectedArtifact) {
			x.ArtifactDigest, _ = ArtifactDigest([]byte("actual received artifacT"), nil)
		}},
		{"zero", func(x *ExpectedArtifact) { x.ArtifactDigest = [32]byte{} }},
		{"format", func(x *ExpectedArtifact) { x.ArtifactFormat = "different-message" }},
		{"arguments", func(x *ExpectedArtifact) { x.CastArguments = Obj{{Key: "amount", Val: Int(4)}} }},
		{"invocation", func(x *ExpectedArtifact) { x.InvocationID = "550e8400-e29b-41d4-a716-446655440001" }},
		{"operation", func(x *ExpectedArtifact) { x.Operation = "other" }},
		{"issuer", func(x *ExpectedArtifact) { x.Issuer = "other" }},
		{"audience", func(x *ExpectedArtifact) { x.Audience = "other" }},
		{"nonce", func(x *ExpectedArtifact) { x.Nonce = NonceRequired("challenge") }},
		{"empty nonce", func(x *ExpectedArtifact) { x.Nonce = NonceRequired("") }},
		{"age zero", func(x *ExpectedArtifact) { x.ProofMaxAge = 0 }},
		{"skew", func(x *ExpectedArtifact) { x.ClockSkew = 61 }},
		{"bad format", func(x *ExpectedArtifact) { x.ArtifactFormat = "non-ASCII-\u00e9" }},
		{"empty format", func(x *ExpectedArtifact) { x.ArtifactFormat = "" }},
		{"long format", func(x *ExpectedArtifact) { x.ArtifactFormat = strings.Repeat("a", 129) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := e
			tc.change(&x)
			if _, err := CheckDetachedArtifactEnvelope(c, x); err != ErrInvalid {
				t.Fatal("context mutation accepted")
			}
		})
	}
	z := Base64urlEncode(make([]byte, 32))
	bad := artifactReplace(t, c.Proof, false, "ba_art", Str(z), hs)
	if _, err := DecodeDetachedArtifactProof(bad, nil); err != ErrInvalid {
		t.Fatal("zero decoded")
	}
	e.ArtifactDigest = [32]byte{}
	if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: bad}, e); err != ErrInvalid {
		t.Fatal("zero pair accepted")
	}
}
func TestDetachedArtifactClosedProducerDecoderAssembly(t *testing.T) {
	c, e, p, _, hs := artifactFixture(t)
	si, err := DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(hs, signingInputMessage(si))
	assembled, err := AssembleDetachedArtifactCompact(si, sig, nil)
	if err != nil || assembled != c.Proof {
		t.Fatal("assembly changed bytes")
	}
	d, err := DecodeDetachedArtifactProof(c.Proof, nil)
	if err != nil || d.Version != 2 || d.Verification != DecodeVerificationNotEvaluated || d.ArtifactDigest != p.ArtifactDigest {
		t.Fatal("decode")
	}
	for _, value := range []Value{Str(Base64urlEncode(make([]byte, 31))), Str(Base64urlEncode(make([]byte, 33))), Str(Base64urlEncode(p.ArtifactDigest[:]) + "="), Str("!"), Int(3)} {
		bad := artifactReplace(t, c.Proof, false, "ba_art", value, hs)
		if _, err := DecodeDetachedArtifactProof(bad, nil); err != ErrInvalid {
			t.Fatal("digest encoding accepted")
		}
	}
	for _, field := range []string{"htm", "htu", "unknown"} {
		bad := artifactReplace(t, c.Proof, false, field, Str("extra"), hs)
		if _, err := DecodeDetachedArtifactProof(bad, nil); err != ErrInvalid {
			t.Fatal("extra claim accepted")
		}
	}
	for _, format := range []string{"", "\n", "\u00e9", strings.Repeat("x", 129)} {
		q := p
		q.ArtifactFormat = format
		if _, err := DetachedArtifactProofSigningInput(q, nil); err != ErrInvalid {
			t.Fatal("invalid producer format")
		}
	}
	q := p
	q.ArtifactDigest = [32]byte{}
	if _, err := DetachedArtifactProofSigningInput(q, nil); err != ErrInvalid {
		t.Fatal("zero producer digest")
	}
	q = p
	q.GrantCompact = "malformed"
	if _, err := DetachedArtifactProofSigningInput(q, nil); err != ErrInvalid {
		t.Fatal("malformed producer grant")
	}
	for _, kind := range []Kind{KindProof, KindGrant, KindLocalLoopbackHTTPProof} {
		bad := si
		bad.Kind = kind
		if _, err := AssembleDetachedArtifactCompact(bad, sig, nil); err != ErrInvalid {
			t.Fatal("wrong kind assembled")
		}
	}
	bad := si
	bad.Payload = []byte("{}")
	if _, err := AssembleDetachedArtifactCompact(bad, sig, nil); err != ErrInvalid {
		t.Fatal("forged input assembled")
	}
	noncanonical := append([]byte{}, sig...)
	copy(noncanonical[32:], groupOrderLE[:])
	if _, err := AssembleDetachedArtifactCompact(si, noncanonical, nil); err != ErrInvalid {
		t.Fatal("noncanonical S assembled")
	}
	copy(noncanonical, sig)
	copy(noncanonical[:32], smallOrderEncodings[0][:])
	if _, err := AssembleDetachedArtifactCompact(si, noncanonical, nil); err != ErrInvalid {
		t.Fatal("small-order R assembled")
	}
	sig[0] ^= 1
	if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(sig)}, e); err != ErrInvalid {
		t.Fatal("bad signature accepted")
	}
	raw := []byte(strings.Replace(string(si.Payload), "\"v\":2", "\"v\":2,\"v\":2", 1))
	dup := SigningInput{Protected: si.Protected, Payload: raw}
	if _, err := DecodeDetachedArtifactProof(artifactSign(t, dup, hs), nil); err != ErrInvalid {
		t.Fatal("duplicate accepted")
	}
	b, _ := BoundsNew(map[string]int{"operation_bytes": 5})
	if _, err := DetachedArtifactProofSigningInput(p, &b); err != ErrInvalid {
		t.Fatal("format bound bypass")
	}
	if _, err := DecodeDetachedArtifactProof(c.Proof, &b); err != ErrInvalid {
		t.Fatal("decode format bound bypass")
	}
	if _, err := AssembleDetachedArtifactCompact(si, ed25519.Sign(hs, signingInputMessage(si)), &b); err != ErrInvalid {
		t.Fatal("assembly format bound bypass")
	}
	badBounds := BoundsMaximum()
	badBounds.ArtifactBytes = 0
	e.Bounds = &badBounds
	if _, err := CheckDetachedArtifactEnvelope(c, e); err != ErrInvalid {
		t.Fatal("combined bounds bypass")
	}
}
func TestDetachedArtifactCrossTypes(t *testing.T) {
	c, e, _, _, hs := artifactFixture(t)
	for _, typ := range []string{"dpop+jwt", "ba+loopback-proof", "ba+cap", "ba+signed-response", "ba+budget-window", "ba+role-attestation", "ba+content-assertion", "ba+chain-anchor", "ba+key-transition", "ba+artifact-proof-es256"} {
		t.Run(typ, func(t *testing.T) {
			bad := artifactReplace(t, c.Proof, true, "typ", Str(typ), hs)
			if _, err := DecodeDetachedArtifactProof(bad, nil); err != ErrInvalid {
				t.Fatal("wrong type decoded")
			}
			if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: bad}, e); err != ErrInvalid {
				t.Fatal("wrong type verified")
			}
		})
	}
	checks := []func() error{func() error { _, x := DecodeProof(c.Proof, nil); return x }, func() error { _, x := (Profile{}).DecodeProof(c.Proof, nil); return x }, func() error { _, x := (EcdsaProfile{}).DecodeProof(c.Proof, nil); return x }, func() error { _, x := DecodeLocalLoopbackHTTPProof(c.Proof, nil); return x }, func() error { _, x := DecodeGrant(c.Proof, nil); return x }, func() error { _, x := (Profile{}).DecodeGrant(c.Proof, nil); return x }, func() error { _, x := (EcdsaProfile{}).DecodeGrant(c.Proof, nil); return x }, func() error { _, x := DecodeAttestation(c.Proof, nil); return x }, func() error { _, x := DecodeContentAssertion(c.Proof, nil); return x }, func() error { _, x := DecodeSignedResponse(c.Proof, nil); return x }, func() error { _, x := DecodeBudgetWindow(c.Proof, nil); return x }}
	for i, check := range checks {
		if check() != ErrInvalid {
			t.Fatalf("existing decoder %d accepted artifact", i)
		}
	}
	for _, major := range []int{1, 3} {
		bad := artifactReplace(t, c.Proof, false, "v", Int(major), hs)
		if _, err := DecodeDetachedArtifactProof(bad, nil); err != ErrInvalid {
			t.Fatal("wrong major decoded")
		}
	}
}
func TestDetachedArtifactInheritedTimeEdges(t *testing.T) {
	c, e, p, is, hs := artifactFixture(t)
	for _, skew := range []int64{0, 60} {
		for _, age := range []int64{1, 300} {
			for _, nonce := range []bool{false, true} {
				x := e
				x.ClockSkew = skew
				x.ProofMaxAge = age
				q := p
				q.HasNonce = nonce
				q.Nonce = "challenge"
				if nonce {
					x.Nonce = NonceRequired(q.Nonce)
				}
				for _, edge := range []struct {
					iat int64
					ok  bool
				}{{1000 - age - skew, true}, {1000 - age - skew - 1, false}, {1000 + skew, true}, {1001 + skew, false}} {
					q.IssuedAt = edge.iat
					si, err := DetachedArtifactProofSigningInput(q, nil)
					if err != nil {
						t.Fatal(err)
					}
					_, err = CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: artifactSign(t, si, hs)}, x)
					if (err == nil) != edge.ok {
						t.Fatalf("proof edge skew=%d age=%d nonce=%v iat=%d: %v", skew, age, nonce, edge.iat, err)
					}
				}
				for _, field := range []string{"iat", "nbf", "exp"} {
					good := 1000 + skew
					bad := good + 1
					if field == "exp" {
						good = 1000 - skew + 1
						bad = good - 1
					}
					for _, edge := range []struct {
						value int64
						ok    bool
					}{{good, true}, {bad, false}} {
						grant := artifactReplace(t, c.Grant, false, field, Int(edge.value), is)
						q.GrantCompact = grant
						q.IssuedAt = 1000
						si, err := DetachedArtifactProofSigningInput(q, nil)
						if err != nil {
							t.Fatal(err)
						}
						_, err = CheckDetachedArtifactEnvelope(Credentials{Grant: grant, Proof: artifactSign(t, si, hs)}, x)
						if (err == nil) != edge.ok {
							t.Fatalf("grant %s edge %d skew=%d: %v", field, edge.value, skew, err)
						}
					}
				}
			}
		}
	}
}

func TestArtifactDigesterRefusesBeforeHashing(t *testing.T) {
	b, _ := BoundsNew(map[string]int{"artifact_bytes": 2})
	d, _ := NewArtifactDigester(&b)
	if _, err := d.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	before := string(d.digest.Sum(nil))
	count := d.count
	if n, err := d.Write([]byte{2, 3}); n != 0 || err != ErrInvalid {
		t.Fatal("crossing chunk accepted")
	}
	if string(d.digest.Sum(nil)) != before || d.count != count {
		t.Fatal("refused chunk was hashed before its bound check")
	}
	if !d.poisoned {
		t.Fatal("refused chunk did not poison state")
	}
}
func TestDetachedArtifactContextGuard(t *testing.T) {
	_, e, _, _, _ := artifactFixture(t)
	b := BoundsMaximum()
	if validateArtifactContext(&e, b) != nil {
		t.Fatal("valid context")
	}
	e.ArtifactDigest = [32]byte{}
	if validateArtifactContext(&e, b) != ErrInvalid {
		t.Fatal("zero expected digest accepted at context guard")
	}
}
func TestDetachedArtifactNonceSelectorAndKeys(t *testing.T) {
	c, e, p, is, hs := artifactFixture(t)
	p.HasNonce = true
	p.Nonce = "challenge"
	si, err := DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	challenged := Credentials{Grant: c.Grant, Proof: artifactSign(t, si, hs)}
	if _, err := CheckDetachedArtifactEnvelope(challenged, e); err != ErrInvalid {
		t.Fatal("surplus nonce accepted")
	}
	e.Nonce = NonceRequired("other")
	if _, err := CheckDetachedArtifactEnvelope(challenged, e); err != ErrInvalid {
		t.Fatal("wrong nonce accepted")
	}
	e.Nonce = NonceRequired("challenge")
	if _, err := CheckDetachedArtifactEnvelope(challenged, e); err != nil {
		t.Fatal("matching nonce rejected")
	}
	e.Nonce = NonceNotRequired()
	p.HasNonce = false
	p.Nonce = ""
	wrong, wrongSecret := artifactPair(t)
	e.TrustedIssuer.PublicKey = wrong
	if _, err := CheckDetachedArtifactEnvelope(c, e); err != ErrInvalid {
		t.Fatal("wrong issuer key accepted")
	}
	e.TrustedIssuer.PublicKey = is.Public().(ed25519.PublicKey)
	for _, major := range []int{1, 3} {
		grant := artifactReplace(t, c.Grant, false, "v", Int(major), is)
		p.GrantCompact = grant
		si, err := DetachedArtifactProofSigningInput(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: grant, Proof: artifactSign(t, si, hs)}, e); err != ErrInvalid {
			t.Fatal("wrong grant major accepted")
		}
	}
	operations := Arr{Obj{{Key: "name", Val: Str("ingest")}, {Key: "selectors", Val: Arr{Obj{{Key: "kind", Val: Str("equals")}, {Key: "path", Val: Arr{Str("amount")}}, {Key: "value", Val: Int(4)}}}}}}
	grant := artifactReplace(t, c.Grant, false, "operations", operations, is)
	p.GrantCompact = grant
	si, err = DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: grant, Proof: artifactSign(t, si, hs)}, e); err != ErrInvalid {
		t.Fatal("selector denial bypassed")
	}
	p.GrantCompact = c.Grant
	p.HolderPublicKey = wrong
	si, err = DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: artifactSign(t, si, wrongSecret)}, e); err != ErrInvalid {
		t.Fatal("wrong holder accepted")
	}
}

func TestDetachedArtifactProducerGuard(t *testing.T) {
	_, _, p, _, _ := artifactFixture(t)
	base := Proof{HolderPublicKey: p.HolderPublicKey, ProofID: p.ProofID, IssuedAt: p.IssuedAt, InvocationID: p.InvocationID, Operation: p.Operation, GrantCompact: p.GrantCompact, CastArguments: p.CastArguments}
	if _, err := successor.proofSigningInputFor(base, nil, proofProfileDetachedArtifact, p.ArtifactDigest, p.ArtifactFormat); err != nil {
		t.Fatal("valid producer guard")
	}
	if _, err := successor.proofSigningInputFor(base, nil, proofProfileDetachedArtifact, [32]byte{}, p.ArtifactFormat); err != ErrInvalid {
		t.Fatal("zero producer digest accepted at first guard")
	}
}

func TestBoundedArtifactCompiledCeiling(t *testing.T) {
	b := BoundsMaximum()
	oversized := make([]byte, b.ArtifactBytes+1)
	if _, err := ArtifactDigest(oversized, &b); err != ErrInvalid {
		t.Fatal("compiled maximum-plus-one artifact accepted")
	}
	d, err := NewArtifactDigester(&b)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for n := 0; n < b.ArtifactBytes; n += len(chunk) {
		if _, err := d.Write(chunk); err != nil {
			t.Fatal("compiled maximum streaming refusal")
		}
	}
	if _, err := d.Sum(); err != nil {
		t.Fatal("compiled maximum streaming digest")
	}
	before := string(d.digest.Sum(nil))
	if n, err := d.Write([]byte{1}); n != 0 || err != ErrInvalid {
		t.Fatal("compiled maximum-plus-one stream accepted")
	}
	if string(d.digest.Sum(nil)) != before {
		t.Fatal("compiled over-bound byte was hashed")
	}
}

func TestDetachedArtifactIsolatedBindings(t *testing.T) {
	c, e, _, _, hs := artifactFixture(t)
	wrongDigest := sha256.Sum256([]byte("different grant bytes"))
	cases := []struct {
		field string
		value Value
	}{{"ath", Str(Base64urlEncode(wrongDigest[:]))}, {"ba_op", Str("different-operation")}, {"ba_inv", Str("550e8400-e29b-41d4-a716-446655440001")}}
	for _, tc := range cases {
		bad := artifactReplace(t, c.Proof, false, tc.field, tc.value, hs)
		if _, err := DecodeDetachedArtifactProof(bad, nil); err != nil {
			t.Fatalf("binding mutation did not parse: %s", tc.field)
		}
		if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: bad}, e); err != ErrInvalid {
			t.Fatalf("isolated %s mutation accepted", tc.field)
		}
	}
}

// Every refusal below follows a successful check of a real native credential
// under the same context. Malformed context cannot explain the refusal.
func TestDetachedArtifactExistingVerifiersRefuse(t *testing.T) {
	c, e, p, is, hs := artifactFixture(t)
	native := Proof{HolderPublicKey: p.HolderPublicKey, ProofID: p.ProofID, IssuedAt: 1000, InvocationID: p.InvocationID, Operation: p.Operation, Method: "POST", TargetURI: "https://receiver.example/ingest", CastArguments: p.CastArguments}
	expected := ExpectedRequest{TrustedIssuer: e.TrustedIssuer, Issuer: e.Issuer, Audience: e.Audience, InvocationID: e.InvocationID, Operation: e.Operation, Method: native.Method, TargetURI: native.TargetURI, CastArguments: e.CastArguments, EvaluationTime: 1000, ProofMaxAge: 300}
	thumb := jwkThumbprintOfKey(p.HolderPublicKey)
	grant := Grant{KeyID: e.TrustedIssuer.KeyID, Issuer: e.Issuer, GrantID: "grant", Audiences: []string{e.Audience}, IssuedAt: 900, NotBefore: 900, ExpiresAt: 1100, HolderThumbprint: Base64urlEncode(thumb[:]), Operations: []OperationDef{{Name: p.Operation, Selectors: []Value{Obj{{Key: "kind", Val: Str("all")}}}}}}
	for _, local := range []bool{false, true} {
		gi, err := GrantSigningInput(grant, nil)
		if err != nil {
			t.Fatal(err)
		}
		g := artifactSign(t, gi, is)
		native.GrantCompact = g
		ctx := expected
		var si SigningInput
		var verify func(Credentials, ExpectedRequest) (EnvelopeFacts, error)
		if local {
			native.TargetURI = "http://127.0.0.1/ingest"
			native.HasNonce = true
			native.Nonce = "challenge"
			ctx.TargetURI = native.TargetURI
			ctx.Nonce = NonceRequired("challenge")
			si, err = LocalLoopbackHTTPProofSigningInput(native, nil)
			verify = CheckLocalLoopbackHTTPEnvelope
		} else {
			si, err = ProofSigningInput(native, nil)
			verify = CheckEnvelope
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verify(Credentials{Grant: g, Proof: artifactSign(t, si, hs)}, ctx); err != nil {
			t.Fatal("native proof control", err)
		}
		if _, err := verify(Credentials{Grant: g, Proof: c.Proof}, ctx); err != ErrInvalid {
			t.Fatal("native verifier accepted artifact")
		}
		decoder := DecodeProof
		name := "major 1 proof"
		if local {
			decoder = DecodeLocalLoopbackHTTPProof
			name = "loopback proof"
		}
		artifactDecoderPair(t, name, artifactSign(t, si, hs), c.Proof, func(compact string) error { _, err := decoder(compact, nil); return err })
		artifactDecoderPair(t, "major 1 grant", g, c.Proof, func(compact string) error { _, err := DecodeGrant(compact, nil); return err })
		if _, err := VerifyGrant(g, e.TrustedIssuer, ExpectedGrant{Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: 1000}); err != nil {
			t.Fatal("major-1 grant verifier control", err)
		}
		if _, err := VerifyGrant(c.Proof, e.TrustedIssuer, ExpectedGrant{Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: 1000}); err != ErrInvalid {
			t.Fatal("native grant verifier accepted artifact")
		}
	}
	native.Method = "POST"
	native.TargetURI = expected.TargetURI
	native.HasNonce = false
	native.GrantCompact = c.Grant
	si, err := (Profile{}).ProofSigningInput(native, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Profile{}).CheckEnvelope(Credentials{Grant: c.Grant, Proof: artifactSign(t, si, hs)}, expected); err != nil {
		t.Fatal("major-2 control", err)
	}
	if _, err := (Profile{}).CheckEnvelope(c, expected); err != ErrInvalid {
		t.Fatal("major-2 verifier accepted artifact")
	}
	if _, err := (Profile{}).VerifyGrant(c.Grant, e.TrustedIssuer, ExpectedGrant{Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: 1000}); err != nil {
		t.Fatal("major-2 grant verifier control", err)
	}
	if _, err := (Profile{}).VerifyGrant(c.Proof, e.TrustedIssuer, ExpectedGrant{Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: 1000}); err != ErrInvalid {
		t.Fatal("major-2 grant verifier accepted artifact")
	}
	artifactDecoderPair(t, "major 2 proof", artifactSign(t, si, hs), c.Proof, func(compact string) error { _, err := (Profile{}).DecodeProof(compact, nil); return err })
	artifactDecoderPair(t, "major 2 grant", c.Grant, c.Proof, func(compact string) error { _, err := (Profile{}).DecodeGrant(compact, nil); return err })
	// Real P-256 keys and low-S signatures establish the major-3 control.
	ik, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ip := elliptic.Marshal(elliptic.P256(), ik.X, ik.Y)
	hp := elliptic.Marshal(elliptic.P256(), hk.X, hk.Y)
	jkt, err := (EcdsaProfile{}).PublicKeyThumbprintRaw(hp, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant.HolderThumbprint = Base64urlEncode(jkt[:])
	gi, err := (EcdsaProfile{}).GrantSigningInput(grant, nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(input SigningInput, key *ecdsa.PrivateKey) string {
		digest := sha256.Sum256(signingInputMessage(input))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		if s.Cmp(p256HalfOrder) > 0 {
			s.Sub(p256Params.N, s)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return Base64urlEncode(input.Protected) + "." + Base64urlEncode(input.Payload) + "." + Base64urlEncode(sig)
	}
	g := sign(gi, ik)
	native.GrantCompact = g
	native.HolderPublicKey = hp
	si, err = (EcdsaProfile{}).ProofSigningInput(native, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := expected
	ctx.TrustedIssuer = TrustedIssuer{KeyID: grant.KeyID, PublicKey: ip}
	if _, err := (EcdsaProfile{}).CheckEnvelope(Credentials{Grant: g, Proof: sign(si, hk)}, ctx); err != nil {
		t.Fatal("major-3 control", err)
	}
	if _, err := (EcdsaProfile{}).CheckEnvelope(Credentials{Grant: g, Proof: c.Proof}, ctx); err != ErrInvalid {
		t.Fatal("major-3 accepted artifact")
	}
	if _, err := (EcdsaProfile{}).VerifyGrant(g, ctx.TrustedIssuer, ExpectedGrant{Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: 1000}); err != nil {
		t.Fatal("major-3 grant verifier control", err)
	}
	if _, err := (EcdsaProfile{}).VerifyGrant(c.Proof, ctx.TrustedIssuer, ExpectedGrant{Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: 1000}); err != ErrInvalid {
		t.Fatal("major-3 grant verifier accepted artifact")
	}
	artifactDecoderPair(t, "major 3 proof", sign(si, hk), c.Proof, func(compact string) error { _, err := (EcdsaProfile{}).DecodeProof(compact, nil); return err })
	artifactDecoderPair(t, "major 3 grant", g, c.Proof, func(compact string) error { _, err := (EcdsaProfile{}).DecodeGrant(compact, nil); return err })
	b := BoundsMaximum()
	history := HistoricalPublicKey{KeyID: e.TrustedIssuer.KeyID, PublicKey: e.TrustedIssuer.PublicKey, ValidFrom: 0, ValidBefore: 2000}
	digest := p.ArtifactDigest
	sr := SignedResponse{ResponderKeyID: history.KeyID, Iss: e.Issuer, Aud: e.Audience, Iat: 1000, Status: 200, RequestDigest: digest, Content: []byte("real content"), ContextDigest: digest, Provenance: []string{"source"}}
	si, err = ResponseSigningInput(sr, &b)
	if err != nil {
		t.Fatal(err)
	}
	srctx := ExpectedSignedResponse{Responder: history, Issuer: sr.Iss, Audience: sr.Aud, RequestDigest: digest, Status: 200, Content: sr.Content, ContextDigest: digest, Bounds: &b}
	if _, err := VerifySignedResponse(artifactSign(t, si, is), srctx); err != nil {
		t.Fatal("signed-response control", err)
	}
	if _, err := VerifySignedResponse(c.Proof, srctx); err != ErrInvalid {
		t.Fatal("signed response accepted artifact")
	}
	artifactDecoderPair(t, "signed response", artifactSign(t, si, is), c.Proof, func(compact string) error { _, err := DecodeSignedResponse(compact, nil); return err })
	bw := BudgetWindow{AttestorKeyID: history.KeyID, Jti: "window", Iss: e.Issuer, Aud: e.Audience, Budget: "budget", GrantDigest: digest, Unit: "calls", Allot: 3, Seq: 1, WindowStart: 900, WindowEnd: 1100, Iat: 900, Nbf: 900, Exp: 1100}
	si, err = BudgetWindowSigningInput(bw, &b)
	if err != nil {
		t.Fatal(err)
	}
	bwctx := ExpectedBudgetWindow{Attestor: history, Issuer: e.Issuer, Audience: e.Audience, Budget: "budget", Unit: "calls", GrantDigest: digest, MinSeq: 1, MaxAge: 300, Now: 1000, Bounds: &b}
	if _, err := VerifyBudgetWindow(artifactSign(t, si, is), bwctx); err != nil {
		t.Fatal("budget-window control", err)
	}
	if _, err := VerifyBudgetWindow(c.Proof, bwctx); err != ErrInvalid {
		t.Fatal("budget window accepted artifact")
	}
	artifactDecoderPair(t, "budget window", artifactSign(t, si, is), c.Proof, func(compact string) error { _, err := DecodeBudgetWindow(compact, nil); return err })
	ca := ContentAssertion{Gen: 1, AttestorKeyID: history.KeyID, Jti: "assertion", Iss: e.Issuer, Aud: e.Audience, Sub: "subject", Profile: "format", ProfileDigest: digest, ContentDigest: digest, Iat: 900, Nbf: 900, Exp: 1100}
	si, err = AssertionSigningInput(ca, &b)
	if err != nil {
		t.Fatal(err)
	}
	cactx := ExpectedContentAssertion{Attestor: history, Issuer: e.Issuer, Audience: e.Audience, Subject: "subject", Profile: "format", ProfileDigest: digest, ContentDigest: digest, Now: 1000, Bounds: &b}
	if _, err := VerifyContentAssertion(artifactSign(t, si, is), cactx); err != nil {
		t.Fatal("content-assertion control", err)
	}
	if _, err := VerifyContentAssertion(c.Proof, cactx); err != ErrInvalid {
		t.Fatal("content assertion accepted artifact")
	}
	artifactDecoderPair(t, "content assertion", artifactSign(t, si, is), c.Proof, func(compact string) error { _, err := DecodeContentAssertion(compact, nil); return err })
	var subject, attestor [32]byte
	copy(subject[:], p.HolderPublicKey)
	copy(attestor[:], e.TrustedIssuer.PublicKey)
	ra := Attestation{AttestorKeyID: history.KeyID, Jti: "attestation", KeyID: "holder", PublicKey: subject, Role: "holder", Nbf: 900, Exp: 1100}
	si, err = AttestationSigningInput(ra, &b)
	if err != nil {
		t.Fatal(err)
	}
	ractx := ExpectedAttestation{Attestor: TrustedAttestor{KeyID: history.KeyID, PublicKey: attestor, ValidFrom: 0, ValidBefore: 2000}, SubjectKeyID: "holder", SubjectPublicKey: subject, Now: 1000, Bounds: &b}
	if _, err := VerifyAttestation(artifactSign(t, si, is), ractx); err != nil {
		t.Fatal("role-attestation control", err)
	}
	artifactDecoderPair(t, "role attestation", artifactSign(t, si, is), c.Proof, func(compact string) error { _, err := DecodeAttestation(compact, nil); return err })
	if _, err := VerifyAttestation(c.Proof, ractx); err != ErrInvalid {
		t.Fatal("role attestation accepted artifact")
	}
}

func TestArtifactOperationAlphabetAcrossMajors(t *testing.T) {
	profiles := map[string]func(string, Value, *Bounds) (string, error){
		"ed25519-base":            RequestDigest,
		"ed25519-range-selectors": (Profile{}).RequestDigest,
		"es256":                   (EcdsaProfile{}).RequestDigest,
	}
	for name, digest := range profiles {
		t.Run(name, func(t *testing.T) {
			for value := 0; value < 256; value++ {
				operation := string([]byte{byte(value)})
				_, err := digest(operation, Null{}, nil)
				if (err == nil) != (value >= 0x20 && value <= 0x7e) {
					t.Errorf("operation byte %#x violates printable ASCII contract", value)
				}
			}
			bounds, err := BoundsNew(map[string]int{"operation_bytes": 2})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := digest("  ", Null{}, &bounds); err != nil {
				t.Error("exact-bound printable spaces refused")
			}
			for _, operation := range []string{"", "   "} {
				if _, err := digest(operation, Null{}, &bounds); err != ErrInvalid {
					t.Error("operation length refusal changed")
				}
			}
		})
	}
}

func TestArtifactPrintableFormatSpace(t *testing.T) {
	for _, format := range []string{"exact-message", "message with space", " leading", "trailing ", " "} {
		t.Run(format, func(t *testing.T) {
			credentials, expected, proof, _, holder := artifactFixture(t)
			if _, err := CheckDetachedArtifactEnvelope(credentials, expected); err != nil {
				t.Fatal("real artifact control failed")
			}
			proof.ArtifactFormat = format
			expected.ArtifactFormat = format
			if _, err := DetachedArtifactProofSigningInput(proof, nil); err != nil {
				t.Error("producer refused printable ASCII format")
			}
			credentials.Proof = artifactReplace(t, credentials.Proof, false, "ba_art_f", Str(format), holder)
			if _, err := DecodeDetachedArtifactProof(credentials.Proof, nil); err != nil {
				t.Error("decoder refused genuinely signed printable ASCII format")
			}
			if _, err := CheckDetachedArtifactEnvelope(credentials, expected); err != nil {
				t.Error("verifier refused genuinely signed printable ASCII format")
			}
		})
	}
}

func TestArtifactPrintableOperationSpace(t *testing.T) {
	for _, operation := range []string{"ingest", "ingest record", " leading", "trailing ", " "} {
		t.Run(operation, func(t *testing.T) {
			credentials, expected, proof, issuer, holder := artifactFixture(t)
			if _, err := CheckDetachedArtifactEnvelope(credentials, expected); err != nil {
				t.Fatal("real artifact control failed")
			}
			selectors := Arr{Obj{{Key: "kind", Val: Str("all")}}}
			operations := Arr{Obj{{Key: "name", Val: Str(operation)}, {Key: "selectors", Val: selectors}}}
			grant := artifactReplace(t, credentials.Grant, false, "operations", operations, issuer)
			grantHash := sha256.Sum256([]byte(grant))
			request, err := JcsEncode(Arr{Str(operation), typedProjection(proof.CastArguments)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			requestHash := sha256.Sum256(append([]byte("BAP2-REQUEST\x00"), request...))
			wire := artifactReplace(t, credentials.Proof, false, "ba_op", Str(operation), holder)
			wire = artifactReplace(t, wire, false, "ath", Str(Base64urlEncode(grantHash[:])), holder)
			wire = artifactReplace(t, wire, false, "ba_req", Str(Base64urlEncode(requestHash[:])), holder)
			proof.Operation, proof.GrantCompact = operation, grant
			expected.Operation = operation
			if _, err := DetachedArtifactProofSigningInput(proof, nil); err != nil {
				t.Error("producer refused printable ASCII operation")
			}
			if _, err := (Profile{}).DecodeGrant(grant, nil); err != nil {
				t.Error("grant decoder refused genuinely signed printable ASCII operation")
			}
			if _, err := DecodeDetachedArtifactProof(wire, nil); err != nil {
				t.Error("proof decoder refused genuinely signed printable ASCII operation")
			}
			if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: grant, Proof: wire}, expected); err != nil {
				t.Error("verifier refused genuinely signed printable ASCII operation")
			}
		})
	}
}

func TestDetachedArtifactUnusedArtifactBits(t *testing.T) {
	c, e, p, _, holder := artifactFixture(t)
	if _, err := CheckDetachedArtifactEnvelope(c, e); err != nil {
		t.Fatal("real signed positive control", err)
	}
	canonical := Base64urlEncode(p.ArtifactDigest[:])
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	index := strings.IndexByte(alphabet, canonical[len(canonical)-1])
	if index < 0 || index&3 != 0 {
		t.Fatal("32-byte canonical tail control")
	}
	changed := canonical[:len(canonical)-1] + string(alphabet[index|1])
	permissive, err := base64.RawURLEncoding.DecodeString(changed)
	if err != nil || string(permissive) != string(p.ArtifactDigest[:]) || changed == canonical {
		t.Fatal("unused-bits mutation must preserve decoded digest", err)
	}
	bad := artifactReplace(t, c.Proof, false, "ba_art", Str(changed), holder)
	parts := strings.Split(bad, ".")
	signature, err := Base64urlDecode(parts[2])
	if err != nil || !ed25519.Verify(p.HolderPublicKey, []byte(parts[0]+"."+parts[1]), signature) {
		t.Fatal("negative proof must have a real valid signature", err)
	}
	if _, err := DecodeDetachedArtifactProof(bad, nil); err != ErrInvalid {
		t.Fatal("noncanonical ba_art unused bits decoded")
	}
	if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: bad}, e); err != ErrInvalid {
		t.Fatal("noncanonical ba_art unused bits verified")
	}
}
func TestDetachedArtifactAssemblyPreservesValidatedJSON(t *testing.T) {
	c, e, p, _, holder := artifactFixture(t)
	original, err := DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	reorder := func(raw []byte) []byte {
		v, err := JsonDecode(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		o, ok := v.(Obj)
		if !ok {
			t.Fatal("expected JSON object")
		}
		out := []byte("{ ")
		for i := len(o) - 1; i >= 0; i-- {
			if i < len(o)-1 {
				out = append(out, ',')
			}
			key, err := JcsEncode(Str(o[i].Key), nil)
			if err != nil {
				t.Fatal(err)
			}
			value, err := JcsEncode(o[i].Val, nil)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, key...)
			out = append(out, ':', ' ')
			out = append(out, value...)
		}
		return append(out, ' ', '}')
	}
	for _, part := range []string{"protected", "payload", "both"} {
		t.Run(part, func(t *testing.T) {
			si := original
			if part != "payload" {
				si.Protected = reorder(si.Protected)
			}
			if part != "protected" {
				si.Payload = reorder(si.Payload)
			}
			signature := ed25519.Sign(holder, signingInputMessage(si))
			want := artifactSign(t, si, holder)
			got, err := AssembleDetachedArtifactCompact(si, signature, nil)
			if err != nil || got != want {
				t.Fatal("validated noncanonical JSON must retain exact signing bytes", err)
			}
			if _, err := DecodeDetachedArtifactProof(got, nil); err != nil {
				t.Fatal("preserved JSON decode", err)
			}
			if _, err := CheckDetachedArtifactEnvelope(Credentials{Grant: c.Grant, Proof: got}, e); err != nil {
				t.Fatal("preserved JSON real verification", err)
			}
			malformed := si
			malformed.Payload = []byte(`{"v":2}`)
			if _, err := AssembleDetachedArtifactCompact(malformed, ed25519.Sign(holder, signingInputMessage(malformed)), nil); err != ErrInvalid {
				t.Fatal("malformed profile input accepted")
			}
			noncanonical := append([]byte(nil), signature...)
			copy(noncanonical[32:], groupOrderLE[:])
			if _, err := AssembleDetachedArtifactCompact(si, noncanonical, nil); err != ErrInvalid {
				t.Fatal("noncanonical S accepted for preserved JSON")
			}
		})
	}
}

func TestDetachedArtifactDecodedFieldAlignment(t *testing.T) {
	for _, challenged := range []bool{false, true} {
		t.Run(fmt.Sprint(challenged), func(t *testing.T) {
			_, _, proof, _, holder := artifactFixture(t)
			proof.HasNonce, proof.Nonce = challenged, "challenge"
			si, err := DetachedArtifactProofSigningInput(proof, nil)
			if err != nil {
				t.Fatal("real proof producer refused")
			}
			decoded, err := DecodeDetachedArtifactProof(artifactSign(t, si, holder), nil)
			if err != nil {
				t.Fatal("real proof decode refused")
			}
			value := reflect.ValueOf(decoded)
			key := value.FieldByName("HolderPublicKey")
			thumb := value.FieldByName("HolderThumbprint")
			if !key.IsValid() || !thumb.IsValid() {
				t.Fatal("decoded holder key and thumbprint are required")
			}
			if key.Kind() != reflect.Slice || string(key.Bytes()) != string(proof.HolderPublicKey) {
				t.Fatal("decoded holder key differs")
			}
			if thumb.Interface() != jwkThumbprintOfKey(proof.HolderPublicKey) {
				t.Fatal("decoded holder thumbprint differs")
			}
			if challenged && (decoded.Nonce == nil || *decoded.Nonce != "challenge") {
				t.Fatal("decoded nonce differs")
			}
			if !challenged && decoded.Nonce != nil {
				t.Fatal("absent nonce changed")
			}
			if decoded.IssuedAt != proof.IssuedAt || decoded.Verification != DecodeVerificationNotEvaluated {
				t.Fatal("decode markers or time differ")
			}
		})
	}
}
