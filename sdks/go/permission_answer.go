package verifier

import (
	"crypto/sha256"
	"encoding/binary"
	"unicode/utf8"
)

const permissionApprovalOperation = "ba.acp.permission.approve"

// PermissionAnswerRequest is the host's exact typed action and opaque ACP session.
type PermissionAnswerRequest struct {
	Operation     string
	CastArguments Value
	SessionID     string
}

// PermissionAnswerEnvelope carries original compact bytes and the outer ACP option.
type PermissionAnswerEnvelope struct{ Grant, Proof, SelectedOption string }

// PermissionAnswerProof supplies holder binding; the producer computes every digest.
type PermissionAnswerProof struct {
	HolderPublicKey                     []byte
	GrantCompact, ProofID, InvocationID string
	IssuedAt                            int64
	HasNonce                            bool
	Nonce                               string
	Request                             PermissionAnswerRequest
	SelectedOption                      string
}

// ExpectedPermissionAnswer is independently derived pending-request context.
type ExpectedPermissionAnswer struct {
	TrustedIssuer                          TrustedIssuer
	Issuer, Audience, InvocationID         string
	Request                                PermissionAnswerRequest
	AllowedOptions                         []string
	EvaluationTime, ClockSkew, ProofMaxAge int64
	Nonce                                  NonceMode
	Bounds                                 *Bounds
}

// PermissionAnswerFacts contains verified values but grants no execution authority.
type PermissionAnswerFacts struct {
	Version                                     int
	Issuer, GrantID                             string
	IssuerKeyFingerprint, HolderThumbprint      [32]byte
	MatchedAudience                             string
	IssuedAt, NotBefore, ExpiresAt              int64
	Authorization                               Authorization
	ProofID                                     string
	ProofIssuedAt                               int64
	InvocationID, Operation                     string
	GrantHash, RequestHash, RequestDigest       [32]byte
	RequestOperation, SessionID, SelectedOption string
}

// PermissionAnswerDecodedProof is parsed data with no signature or trust claim.
type PermissionAnswerDecodedProof struct {
	Version                 int
	ProofID                 string
	IssuedAt                int64
	Nonce                   *string
	InvocationID, Operation string
	GrantHash, RequestHash  [32]byte
	HolderPublicKey         []byte
	HolderThumbprint        [32]byte
	Verification            DecodeStatus
}

func opaquePermissionIdentifier(s string, b Bounds) bool {
	if len(s) == 0 || len(s) > b.IdentifierBytes || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 32 || (c >= 127 && c <= 159) {
			return false
		}
	}
	return true
}

// PermissionAnswerRequestDigest hashes the domain and unsigned length-framed request.
func PermissionAnswerRequestDigest(r PermissionAnswerRequest, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || !opaquePermissionIdentifier(r.SessionID, b) {
		return digest, ErrInvalid
	}
	canonical, err := canonicalRequestBytes(r.Operation, r.CastArguments, b)
	if err != nil {
		return digest, ErrInvalid
	}
	h := sha256.New()
	h.Write([]byte("BAP-PERMISSION-ANSWER\x00REQUEST\x00"))
	for _, piece := range [][]byte{[]byte(r.SessionID), canonical} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(piece)))
		h.Write(size[:])
		h.Write(piece)
	}
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

func permissionProjection(r PermissionAnswerRequest, selected string, b Bounds) ([32]byte, Value, error) {
	if !opaquePermissionIdentifier(selected, b) {
		return [32]byte{}, nil, ErrInvalid
	}
	digest, err := PermissionAnswerRequestDigest(r, &b)
	if err != nil {
		return [32]byte{}, nil, ErrInvalid
	}
	args := Obj{{Key: "operation", Val: Str(r.Operation)}, {Key: "arguments", Val: r.CastArguments},
		{Key: "session_id", Val: Str(r.SessionID)}, {Key: "request_digest", Val: Str(Base64urlEncode(digest[:]))},
		{Key: "selected_option", Val: Str(selected)}}
	if _, err := canonicalRequestBytes(permissionApprovalOperation, args, b); err != nil {
		return [32]byte{}, nil, ErrInvalid
	}
	return digest, args, nil
}

func permissionCanonicalSegments(p compactParts, b Bounds) error {
	for _, raw := range [][]byte{p.Protected, p.Payload} {
		value, err := JsonDecode(raw, &b)
		if err != nil {
			return ErrInvalid
		}
		canonical, err := JcsEncode(value, &b)
		if err != nil || string(canonical) != string(raw) {
			return ErrInvalid
		}
	}
	return nil
}

// PermissionAnswerProofSigningInput fixes the profile, approval operation, and projection.
func PermissionAnswerProofSigningInput(p PermissionAnswerProof, bounds *Bounds) (si SigningInput, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	_, args, err := permissionProjection(p.Request, p.SelectedOption, b)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	if _, err := successor.DecodeGrant(p.GrantCompact, &b); err != nil {
		return SigningInput{}, ErrInvalid
	}
	base := Proof{HolderPublicKey: p.HolderPublicKey, GrantCompact: p.GrantCompact, ProofID: p.ProofID,
		InvocationID: p.InvocationID, IssuedAt: p.IssuedAt, HasNonce: p.HasNonce, Nonce: p.Nonce,
		Operation: permissionApprovalOperation, CastArguments: args}
	si, err = successor.proofSigningInputFor(base, &b, proofProfilePermissionAnswer, [32]byte{}, "")
	if err != nil || validatePermissionSigningInput(si, b) != nil {
		return SigningInput{}, ErrInvalid
	}
	return si, nil
}

func validatePermissionSigningInput(si SigningInput, b Bounds) error {
	if si.Kind != KindPermissionAnswerProof || len(si.Protected) > b.DecodedSegmentBytes || len(si.Payload) > b.DecodedSegmentBytes {
		return ErrInvalid
	}
	h, p := Base64urlEncode(si.Protected), Base64urlEncode(si.Payload)
	sigLen := (b.SignatureBytes*8 + 5) / 6
	if len(h) > b.EncodedSegmentBytes || len(p) > b.EncodedSegmentBytes || sigLen > b.EncodedSegmentBytes || len(h)+len(p)+sigLen+2 > b.CompactBytes {
		return ErrInvalid
	}
	parts := compactParts{Protected: si.Protected, Payload: si.Payload}
	if _, err := decodeProofHeaderFor(parts, b, proofProfilePermissionAnswer); err != nil {
		return ErrInvalid
	}
	if _, err := successor.decodeProofPayloadFor(parts, b, proofProfilePermissionAnswer); err != nil {
		return ErrInvalid
	}
	return nil
}

// AssemblePermissionAnswerCompact checks canonical signature encoding, never signature validity.
func AssemblePermissionAnswerCompact(si SigningInput, signature []byte, bounds *Bounds) (compact string, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || validatePermissionSigningInput(si, b) != nil || len(signature) != b.SignatureBytes {
		return "", ErrInvalid
	}
	parts := compactParts{Protected: si.Protected, Payload: si.Payload}
	key, err := decodeProofHeaderFor(parts, b, proofProfilePermissionAnswer)
	if err != nil || !strictGate(signature, key) {
		return "", ErrInvalid
	}
	return Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(signature), nil
}

// DecodePermissionAnswerProof parses only this profile and returns unverified data.
func DecodePermissionAnswerProof(compact string, bounds *Bounds) (out PermissionAnswerDecodedProof, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return out, ErrInvalid
	}
	parts, err := splitCompact(compact, b)
	if err != nil {
		return out, ErrInvalid
	}
	key, err := decodeProofHeaderFor(parts, b, proofProfilePermissionAnswer)
	if err != nil {
		return out, ErrInvalid
	}
	p, err := successor.decodeProofPayloadFor(parts, b, proofProfilePermissionAnswer)
	if err != nil {
		return out, ErrInvalid
	}
	return PermissionAnswerDecodedProof{Version: 2, ProofID: p.ProofID, IssuedAt: p.IssuedAt, Nonce: p.Nonce,
		InvocationID: p.Invocation, Operation: p.Operation, GrantHash: p.AthRaw, RequestHash: p.BaReqRaw,
		HolderPublicKey: key, HolderThumbprint: jwkThumbprintOfKey(key), Verification: DecodeVerificationNotEvaluated}, nil
}

// CheckPermissionAnswerEnvelope returns facts without reserving an invocation or authorizing effects.
func CheckPermissionAnswerEnvelope(e PermissionAnswerEnvelope, x ExpectedPermissionAnswer) (out PermissionAnswerFacts, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(x.Bounds)
	if err != nil || len(x.AllowedOptions) == 0 || len(x.AllowedOptions) > b.ArrayItems || x.EvaluationTime > int64(b.IntegerMagnitude) || x.EvaluationTime < -int64(b.IntegerMagnitude) {
		return out, ErrInvalid
	}
	seen := map[string]bool{}
	for _, option := range x.AllowedOptions {
		if seen[option] || !opaquePermissionIdentifier(option, b) {
			return out, ErrInvalid
		}
		seen[option] = true
	}
	if !seen[e.SelectedOption] {
		return out, ErrInvalid
	}
	digest, args, err := permissionProjection(x.Request, e.SelectedOption, b)
	if err != nil {
		return out, ErrInvalid
	}
	expected := ExpectedRequest{TrustedIssuer: x.TrustedIssuer, Issuer: x.Issuer, Audience: x.Audience, InvocationID: x.InvocationID,
		Operation: permissionApprovalOperation, CastArguments: args, EvaluationTime: x.EvaluationTime, ClockSkew: x.ClockSkew,
		ProofMaxAge: x.ProofMaxAge, Nonce: x.Nonce, Bounds: &b}
	f, err := successor.checkEnvelopeFor(Credentials{Grant: e.Grant, Proof: e.Proof}, expected, proofProfilePermissionAnswer, nil)
	if err != nil {
		return out, ErrInvalid
	}
	return PermissionAnswerFacts{Version: f.Version(), Issuer: f.Issuer(), GrantID: f.GrantID(), IssuerKeyFingerprint: f.IssuerKeyFingerprint(),
		HolderThumbprint: f.HolderThumbprint(), MatchedAudience: f.MatchedAudience(), IssuedAt: f.IssuedAt(), NotBefore: f.NotBefore(),
		ExpiresAt: f.ExpiresAt(), Authorization: f.Authorization(), ProofID: f.ProofID(), ProofIssuedAt: f.ProofIssuedAt(),
		InvocationID: f.InvocationID(), Operation: f.Operation(), GrantHash: f.GrantHash(), RequestHash: f.RequestHash(), RequestDigest: digest,
		RequestOperation: x.Request.Operation, SessionID: x.Request.SessionID, SelectedOption: e.SelectedOption}, nil
}

// String returns the fixed redacted diagnostic for PermissionAnswerRequest.
func (PermissionAnswerRequest) String() string { return "PermissionAnswerRequest<redacted>" }

// GoString returns the fixed redacted diagnostic for PermissionAnswerRequest.
func (PermissionAnswerRequest) GoString() string { return "PermissionAnswerRequest<redacted>" }

// String returns the fixed redacted diagnostic for PermissionAnswerEnvelope.
func (PermissionAnswerEnvelope) String() string { return "PermissionAnswerEnvelope<redacted>" }

// GoString returns the fixed redacted diagnostic for PermissionAnswerEnvelope.
func (PermissionAnswerEnvelope) GoString() string { return "PermissionAnswerEnvelope<redacted>" }

// String returns the fixed redacted diagnostic for PermissionAnswerProof.
func (PermissionAnswerProof) String() string { return "PermissionAnswerProof<redacted>" }

// GoString returns the fixed redacted diagnostic for PermissionAnswerProof.
func (PermissionAnswerProof) GoString() string { return "PermissionAnswerProof<redacted>" }

// String returns the fixed redacted diagnostic for ExpectedPermissionAnswer.
func (ExpectedPermissionAnswer) String() string { return "ExpectedPermissionAnswer<redacted>" }

// GoString returns the fixed redacted diagnostic for ExpectedPermissionAnswer.
func (ExpectedPermissionAnswer) GoString() string { return "ExpectedPermissionAnswer<redacted>" }

// String returns the fixed redacted diagnostic for PermissionAnswerFacts.
func (PermissionAnswerFacts) String() string { return "PermissionAnswerFacts<redacted>" }

// GoString returns the fixed redacted diagnostic for PermissionAnswerFacts.
func (PermissionAnswerFacts) GoString() string { return "PermissionAnswerFacts<redacted>" }

// String returns the fixed redacted diagnostic for PermissionAnswerDecodedProof.
func (PermissionAnswerDecodedProof) String() string { return "PermissionAnswerDecodedProof<redacted>" }

// GoString returns the fixed redacted diagnostic for PermissionAnswerDecodedProof.
func (PermissionAnswerDecodedProof) GoString() string {
	return "PermissionAnswerDecodedProof<redacted>"
}
