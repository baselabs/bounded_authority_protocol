package verifier

import (
	"bytes"
	"fmt"
)

var roleAttestationP256 = roleAttestationProfile{
	"ES256", "ba+role-attestation-es256", KindRoleAttestationES256, es256PublicKeyBytes, validRoleAttestationP256Key,
}

func validRoleAttestationP256Key(key []byte) bool {
	return len(key) == es256PublicKeyBytes && key[0] == 4 &&
		p256CoordinatesOnCurve(key[1:1+es256CoordinateBytes], key[1+es256CoordinateBytes:])
}

// RoleAttestationES256 exposes the standalone P-256 role-attestation profile.
type RoleAttestationES256 struct{}

// ES256Attestation carries unsigned role claims with a raw, uncompressed P-256 subject key.
type ES256Attestation struct {
	AttestorKeyID string
	Jti           string
	KeyID         string
	PublicKey     []byte
	Role          string
	Nbf           int64
	Exp           int64
}

// ES256ExpectedAttestation carries the caller's trusted attestor, subject binding, and time.
type ES256ExpectedAttestation struct {
	Attestor         HistoricalPublicKey
	SubjectKeyID     string
	SubjectPublicKey []byte
	Now              int64
	Bounds           *Bounds
}

// ES256AttestationSigningInput carries the canonical segment pair and exact bytes to sign.
type ES256AttestationSigningInput struct {
	SigningInput
	Message []byte
}

// ES256AttestationDecoded carries the canonical P-256 role claims before verification.
type ES256AttestationDecoded struct {
	AttestorKeyID string
	Version       int
	Jti           string
	KeyID         string
	PublicKey     [es256PublicKeyBytes]byte
	Role          string
	Nbf           int64
	Exp           int64
	Verification  DecodeStatus
}

// String returns the fixed, redacted diagnostic for decoded claims.
func (ES256AttestationDecoded) String() string {
	return "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>"
}

// GoString returns the same diagnostic for Go syntax formatting.
func (d ES256AttestationDecoded) GoString() string { return d.String() }

// Format uses the redacted diagnostic for every format verb.
func (d ES256AttestationDecoded) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(d.String())) }

type roleAttestationFacts = AttestationFacts

// ES256AttestationFacts carries the verified role binding and both P-256 thumbprints.
type ES256AttestationFacts struct{ roleAttestationFacts }

// Version returns the role-attestation profile version.
func (ES256AttestationFacts) Version() int { return 1 }

// String returns the fixed, redacted diagnostic for verified facts.
func (ES256AttestationFacts) String() string {
	return "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>"
}

// GoString returns the same diagnostic for Go syntax formatting.
func (f ES256AttestationFacts) GoString() string { return f.String() }

// Format uses the redacted diagnostic for every format verb.
func (f ES256AttestationFacts) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(f.String())) }

// AttestationSigningInput validates unsigned claims and returns the exact ES256 signing input.
func (RoleAttestationES256) AttestationSigningInput(a ES256Attestation, bounds *Bounds) (out ES256AttestationSigningInput, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return out, ErrInvalid
	}
	si, err := roleAttestationP256.signingInput(a.AttestorKeyID, attestationClaimsData{
		Jti: a.Jti, KeyID: a.KeyID, PublicKey: a.PublicKey, Role: a.Role, Nbf: a.Nbf, Exp: a.Exp,
	}, b)
	if err != nil {
		return out, ErrInvalid
	}
	return ES256AttestationSigningInput{SigningInput: si, Message: signingInputMessage(si)}, nil
}

// AssembleCompact validates the signing input and frames the original canonical ES256 signature.
func (RoleAttestationES256) AssembleCompact(si ES256AttestationSigningInput, signature []byte, bounds *Bounds) (compact string, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || si.Kind != KindRoleAttestationES256 || validateRawRS(signature) != nil {
		return "", ErrInvalid
	}
	if !fitsRoleAttestationCompact(len(si.Protected), len(si.Payload), b) {
		return "", ErrInvalid
	}
	msg := signingInputMessage(si.SigningInput)
	if !bytes.Equal(msg, si.Message) {
		return "", ErrInvalid
	}
	compact = string(msg) + "." + Base64urlEncode(signature)
	if _, _, err := decodeRoleAttestationES256(compact, b); err != nil {
		return "", ErrInvalid
	}
	return compact, nil
}

// DecodeAttestation validates the compact structure and returns its P-256 role claims.
func (RoleAttestationES256) DecodeAttestation(compact string, bounds *Bounds) (out ES256AttestationDecoded, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return out, ErrInvalid
	}
	out, _, err = decodeRoleAttestationES256(compact, b)
	return out, err
}

func decodeRoleAttestationES256(compact string, b Bounds) (out ES256AttestationDecoded, p compactParts, err error) {
	p, err = splitRoleAttestationCompact(compact, b)
	if err != nil {
		return out, p, ErrInvalid
	}
	kid, err := roleAttestationP256.decodeHeader(p, b)
	if err != nil {
		return out, p, ErrInvalid
	}
	c, err := roleAttestationP256.decodePayload(p, b)
	if err != nil {
		return out, p, ErrInvalid
	}
	return ES256AttestationDecoded{
		AttestorKeyID: kid, Version: 1, Jti: c.Jti, KeyID: c.KeyID,
		PublicKey: [es256PublicKeyBytes]byte(c.PublicKey), Role: c.Role, Nbf: c.Nbf, Exp: c.Exp,
		Verification: DecodeVerificationNotEvaluated,
	}, p, nil
}

// VerifyAttestation verifies the P-256 role binding against the caller's explicit context.
func (RoleAttestationES256) VerifyAttestation(compact string, expected ES256ExpectedAttestation) (out ES256AttestationFacts, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(expected.Bounds)
	if err != nil {
		return out, ErrInvalid
	}
	a := expected.Attestor
	if !validKid(a.KeyID, b.KidBytes) || !validKid(expected.SubjectKeyID, b.KidBytes) ||
		!validRoleAttestationP256Key(a.PublicKey) || !validRoleAttestationP256Key(expected.SubjectPublicKey) {
		return out, ErrInvalid
	}
	if _, ok := integralTime(Int(expected.Now), b); !ok {
		return out, ErrInvalid
	}
	if _, ok := integralTime(Int(a.ValidFrom), b); !ok {
		return out, ErrInvalid
	}
	if !a.ValidBeforeUnbounded {
		if _, ok := integralTime(Int(a.ValidBefore), b); !ok || a.ValidBefore <= a.ValidFrom {
			return out, ErrInvalid
		}
	}
	d, p, err := decodeRoleAttestationES256(compact, b)
	if err != nil || d.AttestorKeyID != a.KeyID || d.KeyID != expected.SubjectKeyID ||
		!bytes.Equal(d.PublicKey[:], expected.SubjectPublicKey) {
		return out, ErrInvalid
	}
	attestorFP, subjectFP := jwkThumbprintOfKeyEC(a.PublicKey), jwkThumbprintOfKeyEC(d.PublicKey[:])
	if a.KeyID == d.KeyID || attestorFP == subjectFP || d.Nbf < a.ValidFrom ||
		(!a.ValidBeforeUnbounded && d.Exp > a.ValidBefore) || expected.Now < d.Nbf || expected.Now >= d.Exp {
		return out, ErrInvalid
	}
	message := []byte(compact[:len(p.ProtectedSeg)+1+len(p.PayloadSeg)])
	if err := verifyECDSA(a.PublicKey, message, p.Signature); err != nil {
		return out, ErrInvalid
	}
	return ES256AttestationFacts{AttestationFacts{data: privateValue(&attestationFactsData{
		AttestorKeyID: a.KeyID, AttestorKeyFingerprint: attestorFP,
		SubjectKeyID: d.KeyID, SubjectKeyFingerprint: subjectFP,
		Role: d.Role, Jti: d.Jti, Nbf: d.Nbf, Exp: d.Exp,
		Verification: AttestationVerificationSignatureAndWindow, Trust: TrustNotEvaluated,
	})}}, nil
}
