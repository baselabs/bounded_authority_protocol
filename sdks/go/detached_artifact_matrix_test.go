package verifier

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
)

func TestDetachedArtifactFinalProducerCeilings(t *testing.T) {
	_, _, p, _, _ := artifactFixture(t)
	// Make the final proof payload larger than its header, nested JWK, and every
	// grant segment, so no earlier parse can supply the expected refusal.
	p.ProofID = strings.Repeat("p", 512)
	si, err := DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(si.Payload) <= len(si.Protected) {
		t.Fatal("payload must decide these ceilings")
	}
	payloadEncoded := len(Base64urlEncode(si.Payload))
	signatureEncoded := len(Base64urlEncode(make([]byte, 64)))
	base := Proof{HolderPublicKey: p.HolderPublicKey, ProofID: p.ProofID, IssuedAt: p.IssuedAt, InvocationID: p.InvocationID, Operation: p.Operation, GrantCompact: p.GrantCompact, CastArguments: p.CastArguments}
	cases := []struct {
		name, key string
		exact     int
	}{
		{"json", "json_bytes", len(si.Payload)},
		{"decoded segment", "decoded_segment_bytes", len(si.Payload)},
		{"encoded segment", "encoded_segment_bytes", payloadEncoded},
		{"compact", "compact_bytes", len(Base64urlEncode(si.Protected)) + payloadEncoded + signatureEncoded + 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, delta := range []int{0, -1} {
				b, err := BoundsNew(map[string]int{tc.key: tc.exact + delta})
				if err != nil {
					t.Fatal(err)
				}
				if err := scanCompact(p.GrantCompact, b); err != nil {
					t.Fatal("grant scan would mask final-segment refusal")
				}
				earlier, err := successor.proofSigningInputFor(base, &b, proofProfileDetachedArtifact, p.ArtifactDigest, p.ArtifactFormat)
				if err != nil || string(earlier.Protected) != string(si.Protected) || string(earlier.Payload) != string(si.Payload) {
					t.Fatal("earlier producer checks must accept the identical final bytes")
				}
				got, err := DetachedArtifactProofSigningInput(p, &b)
				if delta == 0 {
					if err != nil || string(got.Protected) != string(si.Protected) || string(got.Payload) != string(si.Payload) {
						t.Fatal("exact final producer ceiling refused")
					}
				} else if err != ErrInvalid {
					t.Fatal("one-under final producer ceiling accepted")
				}
			}
		})
	}
}

func artifactDecoderPair(t *testing.T, name, native, artifact string, decode func(string) error) {
	t.Helper()
	if err := decode(native); err != nil {
		t.Fatalf("%s native decoder control: %v", name, err)
	}
	if err := decode(artifact); err != ErrInvalid {
		t.Fatalf("%s decoder accepted artifact proof", name)
	}
	t.Logf("%s decoder: native accepted, artifact refused", name)
}

type artifactEvidenceProfile struct {
	name                  string
	current, next         HistoricalPublicKey
	signCurrent, signNext func(SigningInput) string
	fingerprint           func([]byte, *Bounds) ([32]byte, error)
	anchorInput           func(BoundaryAnchor, *Bounds) (SigningInput, error)
	transitionInput       func(KeyTransition, *Bounds) (SigningInput, error)
	row                   func(ConsumptionEntry, *Bounds) (ConsumedEntry, error)
	anchor                func(string, HistoricalPublicKey, ExpectedAnchor) (AnchorFacts, error)
	transition            func(string, HistoricalPublicKey, HistoricalPublicKey, ExpectedKeyTransition) (KeyTransitionFacts, error)
	encode                func(AnchoredExportInput, ExpectedAnchoredExport) (EncodedExport, error)
	verify                func(ArchivedObject, HistoricalKeyChain, ExpectedAnchoredExport) (AnchoredExportFacts, error)
}

func TestDetachedArtifactEvidenceVerifiersRefuse(t *testing.T) {
	c, e, p, is, hs := artifactFixture(t)
	current := HistoricalPublicKey{KeyID: e.TrustedIssuer.KeyID, PublicKey: e.TrustedIssuer.PublicKey, ValidFrom: 0, ValidBefore: 2000}
	next := HistoricalPublicKey{KeyID: "holder", PublicKey: p.HolderPublicKey, ValidFrom: 0, ValidBefore: 2000}
	edSign := func(key ed25519.PrivateKey) func(SigningInput) string {
		return func(si SigningInput) string { return artifactSign(t, si, key) }
	}
	profiles := []artifactEvidenceProfile{
		{"major 1", current, next, edSign(is), edSign(hs), PublicKeyThumbprintRaw, BoundaryAnchorSigningInput, KeyTransitionSigningInput, EncodeConsumptionEntry, VerifyHistoricalAnchor, VerifyKeyTransition, EncodeAnchoredExport, VerifyAnchoredExport},
		{"major 2", current, next, edSign(is), edSign(hs), PublicKeyThumbprintRaw, (Profile{}).BoundaryAnchorSigningInput, (Profile{}).KeyTransitionSigningInput, (Profile{}).EncodeConsumptionEntry, (Profile{}).VerifyHistoricalAnchor, (Profile{}).VerifyKeyTransition, (Profile{}).EncodeAnchoredExport, (Profile{}).VerifyAnchoredExport},
	}
	ecSign := func(key *ecdsa.PrivateKey) func(SigningInput) string {
		return func(si SigningInput) string {
			h := sha256.Sum256(signingInputMessage(si))
			r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
			if err != nil {
				t.Fatal(err)
			}
			if s.Cmp(p256HalfOrder) > 0 {
				s.Sub(p256Params.N, s)
			}
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
			return Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(sig)
		}
	}
	ik, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current.PublicKey = elliptic.Marshal(elliptic.P256(), ik.X, ik.Y)
	next.PublicKey = elliptic.Marshal(elliptic.P256(), nk.X, nk.Y)
	profiles = append(profiles, artifactEvidenceProfile{"major 3", current, next, ecSign(ik), ecSign(nk), (EcdsaProfile{}).PublicKeyThumbprintRaw, (EcdsaProfile{}).BoundaryAnchorSigningInput, (EcdsaProfile{}).KeyTransitionSigningInput, (EcdsaProfile{}).EncodeConsumptionEntry, (EcdsaProfile{}).VerifyHistoricalAnchor, (EcdsaProfile{}).VerifyKeyTransition, (EcdsaProfile{}).EncodeAnchoredExport, (EcdsaProfile{}).VerifyAnchoredExport})
	for _, suite := range profiles {
		t.Run(suite.name, func(t *testing.T) {
			from, err := suite.fingerprint(suite.current.PublicKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			to, err := suite.fingerprint(suite.next.PublicKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			row, err := suite.row(ConsumptionEntry{ChainID: "chain", Commitment: Base64urlEncode(p.ArtifactDigest[:]), PreviousHash: allZeroHashB64, Sequence: 1}, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := BoundaryAnchor{AnchorID: "start", ChainID: "chain", KeyID: suite.current.KeyID, AnchoredAt: 900, Sequence: 0, ChainHash: allZeroHashB64, PublicKey: suite.current.PublicKey}
			end := BoundaryAnchor{AnchorID: "end", ChainID: "chain", KeyID: suite.next.KeyID, AnchoredAt: 1000, Sequence: 1, ChainHash: Base64urlEncode(row.Hash[:]), PublicKey: suite.next.PublicKey}
			tr := KeyTransition{TransitionID: "transition", ChainID: "chain", CurrentKeyID: suite.current.KeyID, NextKeyID: suite.next.KeyID, EffectiveAt: 950, CurrentPublicKey: suite.current.PublicKey, NextPublicKey: suite.next.PublicKey}
			startSI, err := suite.anchorInput(start, nil)
			if err != nil {
				t.Fatal(err)
			}
			endSI, err := suite.anchorInput(end, nil)
			if err != nil {
				t.Fatal(err)
			}
			trSI, err := suite.transitionInput(tr, nil)
			if err != nil {
				t.Fatal(err)
			}
			startBytes, endBytes, trBytes := suite.signCurrent(startSI), suite.signNext(endSI), suite.signCurrent(trSI)
			expectedStart := ExpectedAnchor{AnchorID: start.AnchorID, ChainID: start.ChainID, KeyID: start.KeyID, Sequence: start.Sequence, AnchoredAt: start.AnchoredAt, ChainHash: start.ChainHash, KeyFingerprint: Base64urlEncode(from[:])}
			expectedEnd := ExpectedAnchor{AnchorID: end.AnchorID, ChainID: end.ChainID, KeyID: end.KeyID, Sequence: end.Sequence, AnchoredAt: end.AnchoredAt, ChainHash: end.ChainHash, KeyFingerprint: Base64urlEncode(to[:])}
			expectedTr := ExpectedKeyTransition{TransitionID: tr.TransitionID, ChainID: tr.ChainID, CurrentKeyID: tr.CurrentKeyID, NextKeyID: tr.NextKeyID, EffectiveAt: tr.EffectiveAt, CurrentKeyFingerprint: Base64urlEncode(from[:]), NextKeyFingerprint: Base64urlEncode(to[:])}
			if _, err := suite.anchor(startBytes, suite.current, expectedStart); err != nil {
				t.Fatal("native anchor control", err)
			}
			if _, err := suite.anchor(endBytes, suite.next, expectedEnd); err != nil {
				t.Fatal("native end anchor control", err)
			}
			if _, err := suite.anchor(c.Proof, suite.current, expectedStart); err != ErrInvalid {
				t.Fatal("anchor verifier accepted artifact")
			}
			if _, err := suite.transition(trBytes, suite.current, suite.next, expectedTr); err != nil {
				t.Fatal("native transition control", err)
			}
			if _, err := suite.transition(c.Proof, suite.current, suite.next, expectedTr); err != ErrInvalid {
				t.Fatal("transition verifier accepted artifact")
			}
			input := AnchoredExportInput{Rows: [][]byte{row.Row}, StartAnchor: startBytes, EndAnchor: endBytes, Transitions: []string{trBytes}}
			expected := ExpectedAnchoredExport{Chain: ExpectedChain{ChainID: "chain", FirstSequence: 1, LastSequence: 1, PreviousHash: allZeroHashB64, LastHash: end.ChainHash, RowCount: 1}, StartAnchor: expectedStart, EndAnchor: expectedEnd, Transitions: []ExpectedKeyTransition{expectedTr}, Digest: Base64urlEncode(p.ArtifactDigest[:]), ObjectVersion: "retained"}
			encoded, err := suite.encode(input, expected)
			if err != nil {
				t.Fatal("native export encode control", err)
			}
			expected.Digest = Base64urlEncode(encoded.Digest[:])
			chunks := artifactArchiveChunks(t, encoded.Archive)
			if _, err := suite.verify(ArchivedObject{Chunks: chunks, Version: "retained"}, HistoricalKeyChain{suite.current, suite.next}, expected); err != nil {
				t.Fatal("native export verify control", err)
			}
			// Recompute the actual archive digest after replacing only the selected role
			// frame. Digest failure cannot mask a failure to reject the artifact type.
			for _, frame := range []int{2, 3, len(chunks) - 1} {
				bad := append([][]byte{}, chunks...)
				bad[frame] = appendFrame(nil, []byte(c.Proof))
				h := sha256.New()
				for _, chunk := range bad {
					_, _ = h.Write(chunk)
				}
				changedExpected := expected
				changedExpected.Digest = Base64urlEncode(h.Sum(nil))
				if _, err := suite.verify(ArchivedObject{Chunks: bad, Version: "retained"}, HistoricalKeyChain{suite.current, suite.next}, changedExpected); err != ErrInvalid {
					t.Fatalf("export role frame %d accepted artifact", frame)
				}
			}
			input.StartAnchor = c.Proof
			if _, err := suite.encode(input, expected); err != ErrInvalid {
				t.Fatal("export producer accepted artifact as anchor")
			}
			t.Log("real anchors, transition, and complete export accepted; artifact substitution refused")
		})
	}
}

func artifactArchiveChunks(t *testing.T, archive []byte) [][]byte {
	t.Helper()
	if len(archive) < 20 {
		t.Fatal("short native archive")
	}
	chunks := [][]byte{archive[:20]}
	rest := archive[20:]
	for len(rest) > 0 {
		if len(rest) < 4 {
			t.Fatal("short frame")
		}
		n := int(binary.BigEndian.Uint32(rest[:4]))
		if n <= 0 || n > len(rest)-4 {
			t.Fatal("invalid frame")
		}
		chunks = append(chunks, rest[:4+n])
		rest = rest[4+n:]
	}
	return chunks
}
