package verifier

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
)

type recoveryIdentifierCase struct {
	name, value string
	valid       bool
}

func recoveryIdentifierCases() []recoveryIdentifierCase {
	return []recoveryIdentifierCase{
		{"percent-valid", "urn:good%20value", true}, {"percent-invalid", "urn:bad%GG", false},
		{"angle", "urn:bad<value>", false}, {"quote", "urn:bad\"value", false}, {"backslash", `urn:bad\value`, false},
		{"opaque-brackets", "urn:example:[value]", false}, {"multiple-fragments", "urn:example:#x#y", false},
		{"userinfo", "https://user@example.org/a", true}, {"plain-unicode", "plain-\u00e9", true}, {"plain-nul", "plain\x00identifier", true},
	}
}
func recoveryIdentifierVerdict(t *testing.T, label string, err error, valid bool) {
	t.Helper()
	if (err == nil) != valid || (err != nil && err != ErrInvalid) {
		t.Errorf("%s: accepted=%t, want %t; error=%v", label, err == nil, valid, err)
	}
}

// Rewrite only the selected raw payload members, then actually sign those bytes.
// This reaches the raw verifier even when its public producer refuses the value.
func recoveryIdentifierRewrite(t *testing.T, compact string, changes Obj, sign func(SigningInput) string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatal("raw compact shape")
	}
	protected, err := Base64urlDecode(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Base64urlDecode(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	value, err := JsonDecode(payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	object := value.(Obj)
	for _, change := range changes {
		found := false
		for i := range object {
			if object[i].Key == change.Key {
				object[i].Val = change.Val
				found = true
			}
		}
		if !found {
			t.Fatal("selected member absent")
		}
	}
	payload, err = JcsEncode(object, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sign(SigningInput{Protected: protected, Payload: payload})
}
func TestRecoveryIdentifierRule(t *testing.T) {
	base := recoveryArrivalFor(t, Obj{{Key: "amount", Val: Int(3)}})
	context := recoveryContextFor(base)
	_, baseFacts := recoveryBoth(t, base, context, nil)
	for _, tc := range recoveryIdentifierCases() {
		t.Run(tc.name, func(t *testing.T) {
			for _, field := range []string{"authority_scope", "caller_identity"} {
				t.Run(field, func(t *testing.T) {
					c := context
					if field == "authority_scope" {
						c.AuthorityScope = tc.value
					} else {
						c.CallerIdentity = tc.value
					}
					members, me := RecoveryFingerprint(base.members(c), nil)
					host, he := RecoveryFingerprintForFacts(baseFacts, c, nil)
					recoveryIdentifierVerdict(t, "members context", me, tc.valid)
					recoveryIdentifierVerdict(t, "facts context", he, tc.valid)
					if me == nil && he == nil && members != host {
						t.Error("valid context APIs disagree")
					}
				})
			}
			for _, field := range []string{"issuer", "grant_id", "audience", "proof_id"} {
				t.Run(field, func(t *testing.T) {
					a := base
					constructed := baseFacts
					switch field {
					case "issuer":
						a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, "iss", Str(tc.value), a.issuerSecret)
						a.expected.Issuer = tc.value
						constructed.Issuer = tc.value
					case "grant_id":
						a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, "jti", Str(tc.value), a.issuerSecret)
						constructed.GrantID = tc.value
					case "audience":
						a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, "aud", Arr{Str(tc.value)}, a.issuerSecret)
						a.expected.Audience = tc.value
						constructed.MatchedAudience = tc.value
					case "proof_id":
						a.credentials.Proof = artifactReplace(t, a.credentials.Proof, false, "jti", Str(tc.value), a.holderSecret)
						constructed.ProofID = tc.value
					}
					hash := sha256.Sum256([]byte(a.credentials.Grant))
					a.credentials.Proof = artifactReplace(t, a.credentials.Proof, false, "ath", Str(Base64urlEncode(hash[:])), a.holderSecret)
					facts, ve := CheckDetachedArtifactEnvelope(a.credentials, a.expected)
					recoveryIdentifierVerdict(t, "real signed artifact arrival", ve, tc.valid)
					// These are independent service inputs. The four fact identifiers are not
					// RecoveryMembers fields, so malformed arrivals never imply member denial.
					service, me := RecoveryFingerprint(a.members(context), nil)
					recoveryIdentifierVerdict(t, "independent members", me, true)
					if ve == nil {
						host, he := RecoveryFingerprintForFacts(facts, context, nil)
						recoveryIdentifierVerdict(t, "verified facts", he, tc.valid)
						if he == nil && host != service {
							t.Error("verified service/facts mismatch")
						}
					}
					// A separately constructed facts value has no asserted verified provenance.
					_, ce := RecoveryFingerprintForFacts(constructed, context, nil)
					recoveryIdentifierVerdict(t, "constructed facts value", ce, tc.valid)
					decoded, de := DecodeDetachedArtifactProof(a.credentials.Proof, nil)
					recoveryIdentifierVerdict(t, "artifact proof decoder", de, field != "proof_id" || tc.valid)
					if de == nil && field == "proof_id" && decoded.ProofID != tc.value {
						t.Error("proof identifier rewritten")
					}
					producer := a.proof
					producer.GrantCompact = a.credentials.Grant
					if field == "proof_id" {
						producer.ProofID = tc.value
					}
					_, pe := DetachedArtifactProofSigningInput(producer, nil)
					recoveryIdentifierVerdict(t, "artifact proof producer", pe, field != "proof_id" || tc.valid)
				})
			}
		})
	}
}

type recoveryIdentifierProfile struct {
	name                 string
	grant                Grant
	proof                Proof
	expected             ExpectedRequest
	signGrant, signProof func(SigningInput) string
	grantInput           func(Grant, *Bounds) (SigningInput, error)
	proofInput           func(Proof, *Bounds) (SigningInput, error)
	decodeGrant          func(string, *Bounds) (GrantDecoded, error)
	decodeProof          func(string, *Bounds) (ProofDecoded, error)
	verifyGrant          func(string, TrustedIssuer, ExpectedGrant) (GrantFacts, error)
	envelope             func(Credentials, ExpectedRequest) (EnvelopeFacts, error)
}

func recoveryIdentifierProfiles(t *testing.T) []recoveryIdentifierProfile {
	t.Helper()
	_, e, p, is, hs := artifactFixture(t)
	thumb := jwkThumbprintOfKey(p.HolderPublicKey)
	grant := Grant{KeyID: e.TrustedIssuer.KeyID, Issuer: e.Issuer, GrantID: "grant", Audiences: []string{e.Audience}, IssuedAt: 900, NotBefore: 900, ExpiresAt: 1100, HolderThumbprint: Base64urlEncode(thumb[:]), Operations: []OperationDef{{Name: p.Operation, Selectors: []Value{Obj{{Key: "kind", Val: Str("all")}}}}}}
	proof := Proof{HolderPublicKey: p.HolderPublicKey, ProofID: p.ProofID, IssuedAt: 1000, InvocationID: p.InvocationID, Operation: p.Operation, Method: "POST", TargetURI: "https://receiver.example/ingest", CastArguments: p.CastArguments}
	expected := ExpectedRequest{TrustedIssuer: e.TrustedIssuer, Issuer: e.Issuer, Audience: e.Audience, InvocationID: e.InvocationID, Operation: e.Operation, Method: proof.Method, TargetURI: proof.TargetURI, CastArguments: e.CastArguments, EvaluationTime: 1000, ProofMaxAge: 300}
	edSign := func(key ed25519.PrivateKey) func(SigningInput) string {
		return func(si SigningInput) string { return artifactSign(t, si, key) }
	}
	profiles := []recoveryIdentifierProfile{
		{"major1", grant, proof, expected, edSign(is), edSign(hs), GrantSigningInput, ProofSigningInput, DecodeGrant, DecodeProof, VerifyGrant, CheckEnvelope},
		{"major2", grant, proof, expected, edSign(is), edSign(hs), (Profile{}).GrantSigningInput, (Profile{}).ProofSigningInput, (Profile{}).DecodeGrant, (Profile{}).DecodeProof, (Profile{}).VerifyGrant, (Profile{}).CheckEnvelope},
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hp := elliptic.Marshal(elliptic.P256(), holder.X, holder.Y)
	jkt, err := (EcdsaProfile{}).PublicKeyThumbprintRaw(hp, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant.HolderThumbprint = Base64urlEncode(jkt[:])
	proof.HolderPublicKey = hp
	expected.TrustedIssuer.PublicKey = elliptic.Marshal(elliptic.P256(), issuer.X, issuer.Y)
	ecSign := func(key *ecdsa.PrivateKey) func(SigningInput) string {
		return func(si SigningInput) string {
			digest := sha256.Sum256(signingInputMessage(si))
			r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			if s.Cmp(p256HalfOrder) > 0 {
				s.Sub(p256Params.N, s)
			}
			signature := make([]byte, 64)
			r.FillBytes(signature[:32])
			s.FillBytes(signature[32:])
			return Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(signature)
		}
	}
	return append(profiles, recoveryIdentifierProfile{"major3", grant, proof, expected, ecSign(issuer), ecSign(holder), (EcdsaProfile{}).GrantSigningInput, (EcdsaProfile{}).ProofSigningInput, (EcdsaProfile{}).DecodeGrant, (EcdsaProfile{}).DecodeProof, (EcdsaProfile{}).VerifyGrant, (EcdsaProfile{}).CheckEnvelope})
}
func TestRecoveryInheritedIdentifiersAcrossMajors(t *testing.T) {
	for _, suite := range recoveryIdentifierProfiles(t) {
		t.Run(suite.name, func(t *testing.T) {
			gi, err := suite.grantInput(suite.grant, nil)
			if err != nil {
				t.Fatal(err)
			}
			baseGrant := suite.signGrant(gi)
			baseProof := suite.proof
			baseProof.GrantCompact = baseGrant
			pi, err := suite.proofInput(baseProof, nil)
			if err != nil {
				t.Fatal(err)
			}
			baseCompact := suite.signProof(pi)
			if _, err := suite.envelope(Credentials{Grant: baseGrant, Proof: baseCompact}, suite.expected); err != nil {
				t.Fatal("real baseline", err)
			}
			for _, tc := range recoveryIdentifierCases() {
				t.Run(tc.name, func(t *testing.T) {
					for _, field := range []string{"issuer", "grant_id", "audience", "proof_id"} {
						t.Run(field, func(t *testing.T) {
							g, p, expected := suite.grant, baseProof, suite.expected
							rawGrant, rawProof := baseGrant, baseCompact
							switch field {
							case "issuer":
								g.Issuer = tc.value
								expected.Issuer = tc.value
								rawGrant = recoveryIdentifierRewrite(t, rawGrant, Obj{{Key: "iss", Val: Str(tc.value)}}, suite.signGrant)
							case "grant_id":
								g.GrantID = tc.value
								rawGrant = recoveryIdentifierRewrite(t, rawGrant, Obj{{Key: "jti", Val: Str(tc.value)}}, suite.signGrant)
							case "audience":
								g.Audiences = []string{tc.value}
								expected.Audience = tc.value
								rawGrant = recoveryIdentifierRewrite(t, rawGrant, Obj{{Key: "aud", Val: Arr{Str(tc.value)}}}, suite.signGrant)
							case "proof_id":
								p.ProofID = tc.value
								rawProof = recoveryIdentifierRewrite(t, rawProof, Obj{{Key: "jti", Val: Str(tc.value)}}, suite.signProof)
							}
							hash := sha256.Sum256([]byte(rawGrant))
							p.GrantCompact = rawGrant
							rawProof = recoveryIdentifierRewrite(t, rawProof, Obj{{Key: "ath", Val: Str(Base64urlEncode(hash[:]))}}, suite.signProof)
							grantValid := field == "proof_id" || tc.valid
							proofValid := field != "proof_id" || tc.valid
							_, err := suite.grantInput(g, nil)
							recoveryIdentifierVerdict(t, "grant producer", err, grantValid)
							_, err = suite.proofInput(p, nil)
							recoveryIdentifierVerdict(t, "proof producer", err, proofValid)
							_, err = suite.decodeGrant(rawGrant, nil)
							recoveryIdentifierVerdict(t, "grant decoder", err, grantValid)
							_, err = suite.decodeProof(rawProof, nil)
							recoveryIdentifierVerdict(t, "proof decoder", err, proofValid)
							_, err = suite.verifyGrant(rawGrant, expected.TrustedIssuer, ExpectedGrant{Issuer: expected.Issuer, Audience: expected.Audience, EvaluationTime: 1000})
							recoveryIdentifierVerdict(t, "real signed grant", err, grantValid)
							facts, err := suite.envelope(Credentials{Grant: rawGrant, Proof: rawProof}, expected)
							recoveryIdentifierVerdict(t, "real signed envelope", err, tc.valid)
							if err == nil {
								switch field {
								case "issuer":
									if facts.Issuer() != tc.value {
										t.Error("issuer rewritten")
									}
								case "grant_id":
									if facts.GrantID() != tc.value {
										t.Error("grant ID rewritten")
									}
								case "audience":
									if facts.MatchedAudience() != tc.value {
										t.Error("audience rewritten")
									}
								case "proof_id":
									if facts.ProofID() != tc.value {
										t.Error("proof ID rewritten")
									}
								}
							}
						})
					}
				})
			}
		})
	}
}
