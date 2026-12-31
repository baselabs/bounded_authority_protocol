package verifier

import (
	"crypto/sha256"
	"fmt"
)

// ArtifactDigest computes the domain-separated digest of nonempty exact artifact
// bytes. It refuses an over-bound artifact before hashing any of its bytes.
func ArtifactDigest(artifact []byte, bounds *Bounds) ([32]byte, error) {
	b, err := resolveBounds(bounds)
	if err != nil || len(artifact) == 0 || len(artifact) > b.ArtifactBytes {
		return [32]byte{}, ErrInvalid
	}
	d, err := NewArtifactDigester(&b)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	if _, err = d.Write(artifact); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return d.Sum()
}

// ArtifactDigester hashes received chunks within a fixed byte ceiling. A refused
// Write poisons the instance: every subsequent Write or Sum returns ErrInvalid.
// Its zero value is invalid. A digester must not be used concurrently.
type ArtifactDigester struct {
	digest interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
	count, limit int
	poisoned     bool
}

// NewArtifactDigester resolves the artifact ceiling and hashes only the prefix.
func NewArtifactDigester(bounds *Bounds) (*ArtifactDigester, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return nil, ErrInvalid
	}
	h := sha256.New()
	_, _ = h.Write([]byte(artifactDomain))
	return &ArtifactDigester{digest: h, limit: b.ArtifactBytes}, nil
}

// Write accepts a whole chunk or refuses it without hashing any chunk bytes.
func (d *ArtifactDigester) Write(chunk []byte) (int, error) {
	if d == nil {
		return 0, ErrInvalid
	}
	if d.poisoned || d.digest == nil || d.limit <= 0 || d.limit > BoundsMaximum().ArtifactBytes || d.count < 0 || d.count > d.limit || len(chunk) > d.limit-d.count {
		d.poisoned = true
		return 0, ErrInvalid
	}
	_, _ = d.digest.Write(chunk)
	d.count += len(chunk)
	return len(chunk), nil
}

// Sum returns the current digest without consuming or changing the hash state.
func (d *ArtifactDigester) Sum() ([32]byte, error) {
	var out [32]byte
	if d == nil || d.poisoned || d.digest == nil || d.count <= 0 || d.count > d.limit {
		return out, ErrInvalid
	}
	copy(out[:], d.digest.Sum(nil))
	return out, nil
}

// String exposes only the running count and ceiling, never hash state or bytes.
func (d *ArtifactDigester) String() string {
	if d == nil {
		return "ArtifactDigester<invalid>"
	}
	return fmt.Sprintf("ArtifactDigester<count=%d limit=%d>", d.count, d.limit)
}

// DetachedArtifactProof is a holder proof over an exact artifact digest. The
// signer signs the returned JWS input outside this library.
type DetachedArtifactProof struct {
	HolderPublicKey []byte
	ProofID         string
	IssuedAt        int64
	HasNonce        bool
	Nonce           string
	InvocationID    string
	Operation       string
	GrantCompact    string
	CastArguments   Value
	ArtifactDigest  [32]byte
	ArtifactFormat  string
}

// ExpectedArtifact is host-derived context. ArtifactDigest must be calculated
// from received bytes using a bounded constructor, never copied from the proof.
type ExpectedArtifact struct {
	TrustedIssuer  TrustedIssuer
	Issuer         string
	Audience       string
	InvocationID   string
	Operation      string
	CastArguments  Value
	ArtifactDigest [32]byte
	ArtifactFormat string
	EvaluationTime int64
	ClockSkew      int64
	ProofMaxAge    int64
	Nonce          NonceMode
	Bounds         *Bounds
}

// ArtifactFacts carries verified non-authorizing values, never raw credentials,
// artifact bytes, arguments, nonces, keys, or signatures. It is not a credential.
type ArtifactFacts struct {
	Version              int
	Issuer               string
	GrantID              string
	IssuerKeyFingerprint [32]byte
	HolderThumbprint     [32]byte
	MatchedAudience      string
	IssuedAt             int64
	NotBefore            int64
	ExpiresAt            int64
	Authorization        Authorization
	ProofID              string
	InvocationID         string
	Operation            string
	GrantHash            [32]byte
	RequestHash          [32]byte
	ProofIssuedAt        int64
	ArtifactDigest       [32]byte
	ArtifactFormat       string
}

// DetachedArtifactProofDecoded is unverified parsed proof data. Decoding neither
// verifies the holder signature nor establishes operational authority.
type DetachedArtifactProofDecoded struct {
	HolderPublicKey  []byte
	HolderThumbprint [32]byte
	Version          int
	ProofID          string
	IssuedAt         int64
	Nonce            *string
	InvocationID     string
	Operation        string
	GrantHash        [32]byte
	RequestHash      [32]byte
	ArtifactDigest   [32]byte
	ArtifactFormat   string
	Verification     DecodeStatus
}

// DetachedArtifactProofSigningInput produces the profile's canonical input.
func DetachedArtifactProofSigningInput(p DetachedArtifactProof, bounds *Bounds) (SigningInput, error) {
	si, err := successor.proofSigningInputFor(Proof{HolderPublicKey: p.HolderPublicKey, ProofID: p.ProofID, IssuedAt: p.IssuedAt, HasNonce: p.HasNonce, Nonce: p.Nonce, InvocationID: p.InvocationID, Operation: p.Operation, GrantCompact: p.GrantCompact, CastArguments: p.CastArguments}, bounds, proofProfileDetachedArtifact, p.ArtifactDigest, p.ArtifactFormat)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	b, err := resolveBounds(bounds)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	parts := compactParts{Protected: si.Protected, Payload: si.Payload}
	if len(si.Protected) > b.DecodedSegmentBytes || len(si.Payload) > b.DecodedSegmentBytes || b.SignatureBytes > b.DecodedSegmentBytes {
		return SigningInput{}, ErrInvalid
	}
	if _, err := decodeProofHeaderFor(parts, b, proofProfileDetachedArtifact); err != nil {
		return SigningInput{}, ErrInvalid
	}
	if _, err := successor.decodeProofPayloadFor(parts, b, proofProfileDetachedArtifact); err != nil {
		return SigningInput{}, ErrInvalid
	}
	protected, payload := Base64urlEncode(si.Protected), Base64urlEncode(si.Payload)
	signatureLength := (b.SignatureBytes*8 + 5) / 6
	if len(protected) > b.EncodedSegmentBytes || len(payload) > b.EncodedSegmentBytes || signatureLength > b.EncodedSegmentBytes || len(protected)+len(payload)+signatureLength+2 > b.CompactBytes {
		return SigningInput{}, ErrInvalid
	}
	return si, nil
}

// AssembleDetachedArtifactCompact validates the exact profile and producer
// signature canonicality; it preserves accepted bytes and does not verify signing.
func AssembleDetachedArtifactCompact(si SigningInput, signature []byte, bounds *Bounds) (compact string, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || si.Kind != KindDetachedArtifactProof || len(signature) != b.SignatureBytes || len(si.Protected) > b.DecodedSegmentBytes || len(si.Payload) > b.DecodedSegmentBytes {
		return "", ErrInvalid
	}
	protected, payload := Base64urlEncode(si.Protected), Base64urlEncode(si.Payload)
	if len(protected) > b.EncodedSegmentBytes || len(payload) > b.EncodedSegmentBytes {
		return "", ErrInvalid
	}
	compact = protected + "." + payload + "." + Base64urlEncode(signature)
	parts, err := splitCompact(compact, b)
	if err != nil {
		return "", ErrInvalid
	}
	key, err := decodeProofHeaderFor(parts, b, proofProfileDetachedArtifact)
	if err != nil || !strictGate(signature, key) {
		return "", ErrInvalid
	}
	if _, err := successor.decodeProofPayloadFor(parts, b, proofProfileDetachedArtifact); err != nil {
		return "", ErrInvalid
	}
	return compact, nil
}

// DecodeDetachedArtifactProof selects this profile statically and parses its
// closed member set. It never falls back to another proof profile.
func DecodeDetachedArtifactProof(compact string, bounds *Bounds) (decoded DetachedArtifactProofDecoded, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return decoded, ErrInvalid
	}
	parts, err := splitCompact(compact, b)
	if err != nil {
		return decoded, ErrInvalid
	}
	holderKey, err := decodeProofHeaderFor(parts, b, proofProfileDetachedArtifact)
	if err != nil {
		return decoded, ErrInvalid
	}
	c, err := successor.decodeProofPayloadFor(parts, b, proofProfileDetachedArtifact)
	if err != nil {
		return decoded, ErrInvalid
	}
	return DetachedArtifactProofDecoded{HolderPublicKey: holderKey, HolderThumbprint: jwkThumbprintOfKey(holderKey), Version: 2, ProofID: c.ProofID, IssuedAt: c.IssuedAt, Nonce: c.Nonce, InvocationID: c.Invocation, Operation: c.Operation, GrantHash: c.AthRaw, RequestHash: c.BaReqRaw, ArtifactDigest: c.ArtifactDigest, ArtifactFormat: c.ArtifactFormat, Verification: DecodeVerificationNotEvaluated}, nil
}

// CheckDetachedArtifactEnvelope verifies raw major-2 grant and artifact proof
// bytes through the major-2 core. It grants no operational authority.
func CheckDetachedArtifactEnvelope(creds Credentials, expected ExpectedArtifact) (ArtifactFacts, error) {
	return checkDetachedArtifactProfile(creds, expected, false)
}

func checkDetachedArtifactProfile(creds Credentials, expected ExpectedArtifact, offline bool) (ArtifactFacts, error) {
	f, err := successor.checkEnvelopeFor(creds, ExpectedRequest{TrustedIssuer: expected.TrustedIssuer, Issuer: expected.Issuer, Audience: expected.Audience, EvaluationTime: expected.EvaluationTime, ClockSkew: expected.ClockSkew, InvocationID: expected.InvocationID, Operation: expected.Operation, CastArguments: expected.CastArguments, ProofMaxAge: expected.ProofMaxAge, Nonce: expected.Nonce, Bounds: expected.Bounds}, proofProfileDetachedArtifact, &expected, offline)
	if err != nil {
		return ArtifactFacts{}, ErrInvalid
	}
	return ArtifactFacts{Version: f.Version(), Issuer: f.Issuer(), GrantID: f.GrantID(), IssuerKeyFingerprint: f.IssuerKeyFingerprint(), HolderThumbprint: f.HolderThumbprint(), MatchedAudience: f.MatchedAudience(), IssuedAt: f.IssuedAt(), NotBefore: f.NotBefore(), ExpiresAt: f.ExpiresAt(), Authorization: f.Authorization(), ProofID: f.ProofID(), InvocationID: f.InvocationID(), Operation: f.Operation(), GrantHash: f.GrantHash(), RequestHash: f.RequestHash(), ProofIssuedAt: f.ProofIssuedAt(), ArtifactDigest: expected.ArtifactDigest, ArtifactFormat: expected.ArtifactFormat}, nil
}

// validateArtifactContext runs the profile-local context guard before credentials
// are parsed. The major-2 core owns every inherited context check.
func validateArtifactContext(expected *ExpectedArtifact, b Bounds) error {
	if expected == nil || expected.ArtifactDigest == [32]byte{} || !validOperationName(expected.ArtifactFormat, b.OperationBytes) {
		return ErrInvalid
	}
	return nil
}
