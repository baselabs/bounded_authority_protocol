package verifier

import (
	"crypto/sha256"
	"crypto/subtle"
)

// The signed-response sibling profile bap-signed-response/http/1, implemented
// independently from spec/bap-signed-response-http-v1.md. Verification is pure,
// consults no clock, and is never an authorization decision.

const (
	signedResponseType       = "ba+signed-response"
	signedResponseTokens     = 8
	signedResponseTokenBytes = 256
)

var signedResponseBodyPrefix = []byte("BAP1-RESPONSE-BODY\x00")

// SignedResponseVerification is the closed marker of verified signed-response facts.
type SignedResponseVerification int

const (
	// SignedResponseVerificationSignatureAndBinding is the only verified marker.
	SignedResponseVerificationSignatureAndBinding SignedResponseVerification = iota
)

// SignedResponse is the producer input; Content is the HTTP message content with
// no content coding applied. The signing input computes the body digest itself.
type SignedResponse struct {
	ResponderKeyID string
	Iss            string
	Aud            string
	Iat            int64
	Status         int64
	RequestDigest  [32]byte
	Content        []byte
	ContextDigest  [32]byte
	Provenance     []string
}

// ExpectedSignedResponse is the complete caller-supplied verification context.
// Bounds is required; nil is invalid rather than an implicit default. There is no
// Now: the profile consults no clock.
type ExpectedSignedResponse struct {
	Responder     HistoricalPublicKey
	Issuer        string
	Audience      string
	RequestDigest [32]byte
	Status        int64
	Content       []byte
	ContextDigest [32]byte
	Bounds        *Bounds
}

// DecodedSignedResponse is structural only; no signature, binding, or trust is evaluated.
type DecodedSignedResponse struct {
	Version        int
	ResponderKeyID string
	Iss            string
	Aud            string
	Iat            int64
	Status         int64
	RequestDigest  [32]byte
	BodyDigest     [32]byte
	ContextDigest  [32]byte
	Provenance     []string
	Verification   DecodeStatus
}

// SignedResponseFacts is redacted evidence of the signature and the bindings,
// never an authorization decision. It carries no key, signature, or content.
type SignedResponseFacts struct {
	Version                 int
	ResponderKeyID          string
	ResponderKeyFingerprint [32]byte
	Iss                     string
	Aud                     string
	Iat                     int64
	Status                  int64
	RequestDigest           [32]byte
	BodyDigest              [32]byte
	ContextDigest           [32]byte
	Provenance              []string
	Digest                  [32]byte
	Verification            SignedResponseVerification
	Trust                   Trust
}

type signedResponseClaims struct {
	Iss           string
	Aud           string
	Iat           int64
	Status        int64
	RequestDigest [32]byte
	BodyDigest    [32]byte
	ContextDigest [32]byte
	Provenance    []string
}

func signedResponseBody(content []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(signedResponseBodyPrefix)
	_, _ = h.Write(content)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// BodyDigest hashes exact content (no content coding applied) in the
// BAP1-RESPONSE-BODY domain. Empty content is valid.
func BodyDigest(content []byte, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || len(content) > b.ResponseBodyBytes {
		return [32]byte{}, ErrInvalid
	}
	return signedResponseBody(content), nil
}

func validSignedResponseStatus(status int64) bool { return status >= 200 && status <= 599 }

func validSignedResponseToken(token string) bool {
	if len(token) == 0 || len(token) > signedResponseTokenBytes {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '~' || c == ':' || c == '@' || c == '/' || c == '+' || c == '=' || c == '-':
		default:
			return false
		}
	}
	return true
}

func validSignedResponseProvenance(tokens []string) bool {
	if len(tokens) > signedResponseTokens {
		return false
	}
	seen := make(map[string]struct{}, len(tokens))
	for _, token := range tokens {
		if !validSignedResponseToken(token) {
			return false
		}
		if _, dup := seen[token]; dup {
			return false
		}
		seen[token] = struct{}{}
	}
	return true
}

func validSignedResponseClaims(kid string, c signedResponseClaims, b Bounds) bool {
	magnitude := int64(b.IntegerMagnitude)
	return validKid(kid, b.KidBytes) &&
		validRoleAttestationStringOrURI(c.Iss, b.IdentifierBytes) &&
		validRoleAttestationStringOrURI(c.Aud, b.IdentifierBytes) &&
		c.Iat <= magnitude && c.Iat >= -magnitude &&
		validSignedResponseStatus(c.Status) &&
		c.RequestDigest != [32]byte{} && c.ContextDigest != [32]byte{} &&
		validSignedResponseProvenance(c.Provenance)
}

func signedResponsePayload(c signedResponseClaims) Obj {
	tokens := make(Arr, 0, len(c.Provenance))
	for _, token := range c.Provenance {
		tokens = append(tokens, Str(token))
	}
	return Obj{
		{Key: "aud", Val: Str(c.Aud)},
		{Key: "body_digest", Val: Str(Base64urlEncode(c.BodyDigest[:]))},
		{Key: "context_digest", Val: Str(Base64urlEncode(c.ContextDigest[:]))},
		{Key: "iat", Val: Int(c.Iat)},
		{Key: "iss", Val: Str(c.Iss)},
		{Key: "provenance", Val: tokens},
		{Key: "request_digest", Val: Str(Base64urlEncode(c.RequestDigest[:]))},
		{Key: "status", Val: Int(c.Status)},
		{Key: "v", Val: Int(1)},
	}
}

// ResponseSigningInput produces the deterministic signing bytes.
func ResponseSigningInput(r SignedResponse, bounds *Bounds) (si SigningInput, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || len(r.Content) > b.ResponseBodyBytes {
		return SigningInput{}, ErrInvalid
	}
	c := signedResponseClaims{Iss: r.Iss, Aud: r.Aud, Iat: r.Iat, Status: r.Status, RequestDigest: r.RequestDigest,
		BodyDigest: signedResponseBody(r.Content), ContextDigest: r.ContextDigest, Provenance: r.Provenance}
	if !validSignedResponseClaims(r.ResponderKeyID, c, b) {
		return SigningInput{}, ErrInvalid
	}
	protected, err := JcsEncode(Obj{
		{Key: "alg", Val: Str("EdDSA")}, {Key: "kid", Val: Str(r.ResponderKeyID)}, {Key: "typ", Val: Str(signedResponseType)},
	}, &b)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	payload, err := JcsEncode(signedResponsePayload(c), &b)
	if err != nil || validateProducedSignedResponse(protected, payload, b) != nil {
		return SigningInput{}, ErrInvalid
	}
	return SigningInput{Kind: KindSignedResponse, Protected: protected, Payload: payload}, nil
}

// AssembleSignedResponseCompact assembles and revalidates the compact from an external signature.
func AssembleSignedResponseCompact(si SigningInput, signature []byte, bounds *Bounds) (compact string, err error) {
	defer closedResult(&err)
	if si.Kind != KindSignedResponse {
		return "", ErrInvalid
	}
	b, err := resolveBounds(bounds)
	if err != nil || len(signature) != b.SignatureBytes {
		return "", ErrInvalid
	}
	protectedSeg, payloadSeg, signatureSeg := Base64urlEncode(si.Protected), Base64urlEncode(si.Payload), Base64urlEncode(signature)
	if len(protectedSeg) > b.EncodedSegmentBytes || len(payloadSeg) > b.EncodedSegmentBytes || len(signatureSeg) > b.EncodedSegmentBytes {
		return "", ErrInvalid
	}
	compact = protectedSeg + "." + payloadSeg + "." + signatureSeg
	if _, err := decodeSignedResponseParts(compact, b); err != nil {
		return "", ErrInvalid
	}
	return compact, nil
}

// DecodeSignedResponse decodes bounded fields without evaluating the signature, bindings, or trust.
func DecodeSignedResponse(compact string, bounds *Bounds) (decoded DecodedSignedResponse, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return DecodedSignedResponse{}, ErrInvalid
	}
	parts, err := decodeSignedResponseParts(compact, b)
	if err != nil {
		return DecodedSignedResponse{}, ErrInvalid
	}
	c := parts.Claims
	return DecodedSignedResponse{Version: 1, ResponderKeyID: parts.KeyID, Iss: c.Iss, Aud: c.Aud, Iat: c.Iat, Status: c.Status,
		RequestDigest: c.RequestDigest, BodyDigest: c.BodyDigest, ContextDigest: c.ContextDigest, Provenance: c.Provenance,
		Verification: DecodeVerificationNotEvaluated}, nil
}

// ResponseDigest hashes exact profile-parseable compact bytes; it establishes no signature or trust.
func ResponseDigest(compact string, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	if _, err := decodeSignedResponseParts(compact, b); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte(compact)), nil
}

// VerifySignedResponse checks, in order, the expected context with no hashing, the
// structure, the bindings, key-window containment, the signature, and then the
// body digest computed once from the received content.
func VerifySignedResponse(compact string, expected ExpectedSignedResponse) (facts SignedResponseFacts, err error) {
	defer closedResult(&err)
	return verifySignedResponseCore(compact, expected, signedResponseBody)
}

// verifySignedResponseCore takes the body hasher as a parameter so the white-box
// work pin can observe how many body hashes a verification performs, the seam
// verifyAnchoredExportCore uses for archive hashing.
func verifySignedResponseCore(compact string, expected ExpectedSignedResponse, bodyHash func([]byte) [32]byte) (facts SignedResponseFacts, err error) {
	if expected.Bounds == nil {
		return SignedResponseFacts{}, ErrInvalid
	}
	b, err := resolveBounds(expected.Bounds)
	if err != nil || validateExpectedSignedResponse(expected, b) != nil {
		return SignedResponseFacts{}, ErrInvalid
	}
	parts, err := decodeSignedResponseParts(compact, b)
	if err != nil || parts.KeyID != expected.Responder.KeyID {
		return SignedResponseFacts{}, ErrInvalid
	}
	c := parts.Claims
	if c.Iss != expected.Issuer || c.Aud != expected.Audience || c.Status != expected.Status ||
		subtle.ConstantTimeCompare(c.RequestDigest[:], expected.RequestDigest[:]) != 1 ||
		subtle.ConstantTimeCompare(c.ContextDigest[:], expected.ContextDigest[:]) != 1 {
		return SignedResponseFacts{}, ErrInvalid
	}
	if c.Iat < expected.Responder.ValidFrom || (!expected.Responder.ValidBeforeUnbounded && c.Iat >= expected.Responder.ValidBefore) {
		return SignedResponseFacts{}, ErrInvalid
	}
	si := SigningInput{Kind: KindSignedResponse, Protected: parts.Compact.Protected, Payload: parts.Compact.Payload}
	if verifyEd25519(expected.Responder.PublicKey, signingInputMessage(si), parts.Compact.Signature) != nil {
		return SignedResponseFacts{}, ErrInvalid
	}
	received := bodyHash(expected.Content)
	if subtle.ConstantTimeCompare(c.BodyDigest[:], received[:]) != 1 {
		return SignedResponseFacts{}, ErrInvalid
	}
	return SignedResponseFacts{
		Version: 1, ResponderKeyID: parts.KeyID, ResponderKeyFingerprint: jwkThumbprintOfKey(expected.Responder.PublicKey),
		Iss: c.Iss, Aud: c.Aud, Iat: c.Iat, Status: c.Status, RequestDigest: c.RequestDigest, BodyDigest: c.BodyDigest,
		ContextDigest: c.ContextDigest, Provenance: c.Provenance, Digest: sha256.Sum256([]byte(compact)),
		Verification: SignedResponseVerificationSignatureAndBinding, Trust: TrustNotEvaluated,
	}, nil
}

type decodedSignedResponse struct {
	Compact compactParts
	KeyID   string
	Claims  signedResponseClaims
}

func decodeSignedResponseParts(compact string, b Bounds) (decodedSignedResponse, error) {
	p, err := splitContentAssertionCompact(compact, b)
	if err != nil {
		return decodedSignedResponse{}, ErrInvalid
	}
	kid, err := decodeSiblingHeader(p, b, signedResponseType)
	if err != nil {
		return decodedSignedResponse{}, ErrInvalid
	}
	claims, err := decodeSignedResponsePayload(p, b)
	if err != nil || !validSignedResponseClaims(kid, claims, b) {
		return decodedSignedResponse{}, ErrInvalid
	}
	return decodedSignedResponse{Compact: p, KeyID: kid, Claims: claims}, nil
}

// decodeSiblingHeader parses the closed canonical {alg, kid, typ} header of an
// Ed25519 sibling attestation profile with the given protected type.
func decodeSiblingHeader(p compactParts, b Bounds, typ string) (string, error) {
	v, err := JsonDecode(p.Protected, &b)
	if err != nil {
		return "", ErrInvalid
	}
	obj, ok := v.(Obj)
	if !ok || len(obj) != 3 {
		return "", ErrInvalid
	}
	var kid string
	seen := map[string]bool{}
	for _, m := range obj {
		if seen[m.Key] {
			return "", ErrInvalid
		}
		seen[m.Key] = true
		switch m.Key {
		case "alg":
			if s, ok := m.Val.(Str); !ok || s != "EdDSA" {
				return "", ErrInvalid
			}
		case "typ":
			if s, ok := m.Val.(Str); !ok || string(s) != typ {
				return "", ErrInvalid
			}
		case "kid":
			s, ok := m.Val.(Str)
			if !ok {
				return "", ErrInvalid
			}
			kid = string(s)
		default:
			return "", ErrInvalid
		}
	}
	if !validKid(kid, b.KidBytes) {
		return "", ErrInvalid
	}
	canonical, err := JcsEncode(obj, &b)
	if err != nil || string(canonical) != string(p.Protected) {
		return "", ErrInvalid
	}
	return kid, nil
}

func decodeSignedResponsePayload(p compactParts, b Bounds) (signedResponseClaims, error) {
	var out signedResponseClaims
	v, err := JsonDecode(p.Payload, &b)
	if err != nil {
		return out, ErrInvalid
	}
	obj, ok := v.(Obj)
	if !ok || len(obj) != 9 {
		return out, ErrInvalid
	}
	seen := map[string]bool{}
	for _, m := range obj {
		if seen[m.Key] {
			return out, ErrInvalid
		}
		seen[m.Key] = true
		switch m.Key {
		case "v":
			if i, ok := m.Val.(Int); !ok || i != 1 {
				return out, ErrInvalid
			}
		case "iss":
			if out.Iss, ok = contentString(m.Val); !ok {
				return out, ErrInvalid
			}
		case "aud":
			if out.Aud, ok = contentString(m.Val); !ok {
				return out, ErrInvalid
			}
		case "iat":
			if out.Iat, ok = integralTime(m.Val, b); !ok {
				return out, ErrInvalid
			}
		case "status":
			i, ok := m.Val.(Int)
			if !ok {
				return out, ErrInvalid
			}
			out.Status = int64(i)
		case "request_digest":
			if out.RequestDigest, ok = contentDigestValue(m.Val); !ok {
				return out, ErrInvalid
			}
		case "body_digest":
			if out.BodyDigest, ok = contentDigestValue(m.Val); !ok {
				return out, ErrInvalid
			}
		case "context_digest":
			if out.ContextDigest, ok = contentDigestValue(m.Val); !ok {
				return out, ErrInvalid
			}
		case "provenance":
			arr, ok := m.Val.(Arr)
			if !ok {
				return out, ErrInvalid
			}
			out.Provenance = make([]string, 0, len(arr))
			for _, item := range arr {
				s, ok := item.(Str)
				if !ok {
					return out, ErrInvalid
				}
				out.Provenance = append(out.Provenance, string(s))
			}
		default:
			return out, ErrInvalid
		}
	}
	if len(seen) != 9 {
		return out, ErrInvalid
	}
	canonical, err := JcsEncode(obj, &b)
	if err != nil || string(canonical) != string(p.Payload) {
		return out, ErrInvalid
	}
	return out, nil
}

func validateProducedSignedResponse(protected, payload []byte, b Bounds) error {
	if len(protected) > b.DecodedSegmentBytes || len(payload) > b.DecodedSegmentBytes || b.SignatureBytes > b.DecodedSegmentBytes {
		return ErrInvalid
	}
	p := compactParts{Protected: protected, Payload: payload}
	kid, err := decodeSiblingHeader(p, b, signedResponseType)
	if err != nil {
		return ErrInvalid
	}
	claims, err := decodeSignedResponsePayload(p, b)
	if err != nil || !validSignedResponseClaims(kid, claims, b) {
		return ErrInvalid
	}
	projected := len(Base64urlEncode(protected)) + len(Base64urlEncode(payload)) + len(Base64urlEncode(make([]byte, b.SignatureBytes))) + 2
	if projected > b.CompactBytes || projected > b.AnchorBytes {
		return ErrInvalid
	}
	return nil
}

func validateExpectedSignedResponse(e ExpectedSignedResponse, b Bounds) error {
	magnitude := int64(b.IntegerMagnitude)
	if !validKid(e.Responder.KeyID, b.KidBytes) || len(e.Responder.PublicKey) != b.PublicKeyBytes ||
		!validRoleAttestationStringOrURI(e.Issuer, b.IdentifierBytes) || !validRoleAttestationStringOrURI(e.Audience, b.IdentifierBytes) ||
		e.RequestDigest == [32]byte{} || e.ContextDigest == [32]byte{} || !validSignedResponseStatus(e.Status) ||
		len(e.Content) > b.ResponseBodyBytes || e.Responder.ValidFrom > magnitude || e.Responder.ValidFrom < -magnitude {
		return ErrInvalid
	}
	if !e.Responder.ValidBeforeUnbounded && (e.Responder.ValidBefore > magnitude || e.Responder.ValidBefore < -magnitude || e.Responder.ValidBefore <= e.Responder.ValidFrom) {
		return ErrInvalid
	}
	return nil
}
