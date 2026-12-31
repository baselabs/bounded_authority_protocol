package verifier

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

const signedBoundaryCorpusPin = "d1a3773c53cd3e4d4ab235c7d2ac77df4f92f37566f3778c9aad88d7daf65577"

type signedBoundaryExpected struct {
	Issuer         string          `json:"issuer"`
	Audience       string          `json:"audience"`
	EvaluationTime int64           `json:"evaluation_time"`
	ClockSkew      int64           `json:"clock_skew"`
	Method         string          `json:"method"`
	TargetURI      string          `json:"target_uri"`
	InvocationID   string          `json:"invocation_id"`
	Operation      string          `json:"operation"`
	CastArguments  json.RawMessage `json:"cast_arguments"`
	ProofMaxAge    int64           `json:"proof_max_age"`
	Nonce          *string         `json:"nonce"`
}
type signedBoundaryProfile struct {
	Major  int `json:"major"`
	Issuer struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	} `json:"issuer"`
	Expected    signedBoundaryExpected `json:"expected"`
	Credentials Credentials            `json:"credentials"`
}
type signedBoundaryCase struct {
	ID           string `json:"id"`
	Major        int    `json:"major"`
	Surface      string `json:"surface"`
	Compact      string `json:"compact"`
	ProofCompact string `json:"proof_compact,omitempty"`
	Expected     struct {
		Decode string `json:"decode"`
		Verify string `json:"verify"`
	} `json:"expected"`
}

// This test-only file carries independently signed native regression inputs,
// not a new wire profile. No SDK producer supplies the expected verdicts.
func TestSignedNativeBoundaryCorpus(t *testing.T) {
	raw := siblingRead(t, "conformance/priv/conformance/application-profiles", "detached-artifact-boundaries.json")
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != signedBoundaryCorpusPin {
		t.Fatal("uncertified native boundary data")
	}
	var corpus struct {
		Purpose         string                  `json:"purpose"`
		Revision        int                     `json:"revision"`
		PrivateMaterial bool                    `json:"private_material_tracked"`
		Profiles        []signedBoundaryProfile `json:"profiles"`
		Cases           []signedBoundaryCase    `json:"cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Purpose != "signed-native-boundary-regressions" || corpus.Revision != 1 || corpus.PrivateMaterial || len(corpus.Profiles) != 3 || len(corpus.Cases) != 33 {
		t.Fatal("native boundary roster")
	}
	profiles := map[int]signedBoundaryProfile{}
	for _, p := range corpus.Profiles {
		if p.Major < 1 || p.Major > 3 || profiles[p.Major].Major != 0 {
			t.Fatal("major census")
		}
		profiles[p.Major] = p
	}
	seen := map[string]bool{}
	valid, invalid := 0, 0
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			p, ok := profiles[c.Major]
			if !ok || c.ID == "" || seen[c.ID] {
				t.Fatal("case identity")
			}
			seen[c.ID] = true
			creds := p.Credentials
			if c.Surface == "grant" {
				creds.Grant = c.Compact
				if c.ProofCompact != "" {
					creds.Proof = c.ProofCompact
				}
			} else if c.Surface == "proof" {
				creds.Proof = c.Compact
			} else {
				t.Fatal("surface")
			}
			args, err := JsonDecode(p.Expected.CastArguments, nil)
			if err != nil {
				t.Fatal(err)
			}
			expected := ExpectedRequest{TrustedIssuer: TrustedIssuer{KeyID: p.Issuer.KeyID, PublicKey: siblingB64(t, p.Issuer.PublicKey)}, Issuer: p.Expected.Issuer, Audience: p.Expected.Audience, EvaluationTime: p.Expected.EvaluationTime, ClockSkew: p.Expected.ClockSkew, Method: p.Expected.Method, TargetURI: p.Expected.TargetURI, InvocationID: p.Expected.InvocationID, Operation: p.Expected.Operation, CastArguments: args, ProofMaxAge: p.Expected.ProofMaxAge}
			if p.Expected.Nonce != nil {
				expected.Nonce = NonceRequired(*p.Expected.Nonce)
			}
			// Every target, including malformed grammar, has an actual valid signature.
			key := expected.TrustedIssuer.PublicKey
			if c.Surface == "proof" {
				parts := strings.Split(p.Credentials.Proof, ".")
				header, err := Base64urlDecode(parts[0])
				if err != nil {
					t.Fatal(err)
				}
				var h struct {
					JWK map[string]string `json:"jwk"`
				}
				if err := json.Unmarshal(header, &h); err != nil {
					t.Fatal(err)
				}
				key = siblingB64(t, h.JWK["x"])
				if c.Major == 3 {
					key = append(append([]byte{4}, key...), siblingB64(t, h.JWK["y"])...)
				}
			}
			parts := strings.Split(c.Compact, ".")
			if len(parts) != 3 {
				t.Fatal("compact")
			}
			sig := siblingB64(t, parts[2])
			message := []byte(parts[0] + "." + parts[1])
			signatureOK := false
			if c.Major == 3 {
				x, y := elliptic.Unmarshal(elliptic.P256(), key)
				if x != nil && len(sig) == 64 {
					hash := sha256.Sum256(message)
					signatureOK = ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
				}
			} else {
				signatureOK = ed25519.Verify(ed25519.PublicKey(key), message, sig)
			}
			if !signatureOK {
				t.Fatal("independent signed target lost its cryptographic positive control")
			}
			var de, ve error
			var facts EnvelopeFacts
			switch c.Major {
			case 1:
				if c.Surface == "grant" {
					_, de = DecodeGrant(c.Compact, nil)
				} else {
					_, de = DecodeProof(c.Compact, nil)
				}
				facts, ve = CheckEnvelope(creds, expected)
			case 2:
				if c.Surface == "grant" {
					_, de = (Profile{}).DecodeGrant(c.Compact, nil)
				} else {
					_, de = (Profile{}).DecodeProof(c.Compact, nil)
				}
				facts, ve = (Profile{}).CheckEnvelope(creds, expected)
			case 3:
				if c.Surface == "grant" {
					_, de = (EcdsaProfile{}).DecodeGrant(c.Compact, nil)
				} else {
					_, de = (EcdsaProfile{}).DecodeProof(c.Compact, nil)
				}
				facts, ve = (EcdsaProfile{}).CheckEnvelope(creds, expected)
			}
			if (de == nil) != (c.Expected.Decode == "valid") || (de != nil && de != ErrInvalid) {
				t.Fatalf("decode %v expected %s", de, c.Expected.Decode)
			}
			if (ve == nil) != (c.Expected.Verify == "valid") || (ve != nil && ve != ErrInvalid) {
				t.Fatalf("verify %v expected %s", ve, c.Expected.Verify)
			}
			if ve == nil {
				if facts.Authorization() != AuthorizationNotEvaluated {
					t.Fatal("facts authority marker")
				}
				valid++
			} else {
				invalid++
			}
		})
	}
	if valid != 6 || invalid != 27 || len(seen) != 33 {
		t.Fatalf("native boundary counts valid=%d invalid=%d", valid, invalid)
	}
	t.Logf("SIGNED_NATIVE_BOUNDARIES rows=33 valid=6 invalid=27 real_signature_controls=33 majors=3 decode_calls=33 combined_calls=33")
}
