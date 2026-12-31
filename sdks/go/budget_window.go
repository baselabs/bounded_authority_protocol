package verifier

import (
	"crypto/sha256"
	"crypto/subtle"
)

// The grant-referencing sibling profile bap-budget-window/1, implemented
// independently from spec/bap-budget-window-v1.md. Verification checks the
// signature and the window only; AllotmentHeadroom is the one money comparison.

const budgetWindowType = "ba+budget-window"

// BudgetWindow is the producer input: one allotment of one meter, for one window,
// to one durable draw state, bound to a grant by digest.
type BudgetWindow struct {
	AttestorKeyID string
	Jti           string
	Iss           string
	Aud           string
	Budget        string
	GrantDigest   [32]byte
	Unit          string
	Allot         int64
	Seq           int64
	WindowStart   int64
	WindowEnd     int64
	Iat           int64
	Nbf           int64
	Exp           int64
}

// ExpectedBudgetWindow is the complete caller-supplied context. Issuer, Budget,
// and Unit come from host trust configuration, never from presented bytes. There
// is no draw: the draw arithmetic is AllotmentHeadroom.
type ExpectedBudgetWindow struct {
	Attestor    HistoricalPublicKey
	Issuer      string
	Audience    string
	Budget      string
	Unit        string
	GrantDigest [32]byte
	MinSeq      int64
	MaxAge      int64
	Now         int64
	Bounds      *Bounds
}

// DecodedBudgetWindow is structural only; no signature, window, or trust is evaluated.
type DecodedBudgetWindow struct {
	Version       int
	AttestorKeyID string
	budgetWindowClaims
	Verification DecodeStatus
}

// BudgetWindowFacts is redacted, non-authorizing evidence of the signature and
// window checks. It never says a budget is unspent.
type BudgetWindowFacts struct {
	Version                int
	AttestorKeyID          string
	AttestorKeyFingerprint [32]byte
	budgetWindowClaims
	Digest       [32]byte
	Verification AttestationVerification
	Trust        Trust
}

type budgetWindowClaims struct {
	Jti         string
	Iss         string
	Aud         string
	Budget      string
	GrantDigest [32]byte
	Unit        string
	Allot       int64
	Seq         int64
	WindowStart int64
	WindowEnd   int64
	Iat         int64
	Nbf         int64
	Exp         int64
}

func (w BudgetWindow) claims() budgetWindowClaims {
	return budgetWindowClaims{Jti: w.Jti, Iss: w.Iss, Aud: w.Aud, Budget: w.Budget, GrantDigest: w.GrantDigest, Unit: w.Unit,
		Allot: w.Allot, Seq: w.Seq, WindowStart: w.WindowStart, WindowEnd: w.WindowEnd, Iat: w.Iat, Nbf: w.Nbf, Exp: w.Exp}
}

func budgetMagnitude(v, magnitude int64) bool { return v >= 0 && v <= magnitude }

// validBudgetWindowClaims enforces the structural laws:
// 0 <= allot <= M, 1 <= seq <= M, 0 <= window_start <= nbf < exp <= window_end <= M, 0 <= iat <= nbf.
func validBudgetWindowClaims(kid string, c budgetWindowClaims, b Bounds) bool {
	m := int64(b.IntegerMagnitude)
	for _, s := range []string{c.Jti, c.Iss, c.Aud, c.Budget, c.Unit} {
		if !validRoleAttestationStringOrURI(s, b.IdentifierBytes) {
			return false
		}
	}
	for _, v := range []int64{c.Allot, c.Seq, c.WindowStart, c.WindowEnd, c.Iat, c.Nbf, c.Exp} {
		if !budgetMagnitude(v, m) {
			return false
		}
	}
	return validKid(kid, b.KidBytes) && c.Seq >= 1 && c.WindowStart <= c.Nbf && c.Nbf < c.Exp && c.Exp <= c.WindowEnd && c.Iat <= c.Nbf
}

// BudgetWindowSigningInput produces the deterministic signing bytes.
func BudgetWindowSigningInput(w BudgetWindow, bounds *Bounds) (si SigningInput, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	c := w.claims()
	if err != nil || !validBudgetWindowClaims(w.AttestorKeyID, c, b) {
		return SigningInput{}, ErrInvalid
	}
	protected, err := JcsEncode(Obj{
		{Key: "alg", Val: Str("EdDSA")}, {Key: "kid", Val: Str(w.AttestorKeyID)}, {Key: "typ", Val: Str(budgetWindowType)},
	}, &b)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	payload, err := JcsEncode(Obj{
		{Key: "allot", Val: Int(c.Allot)}, {Key: "aud", Val: Str(c.Aud)}, {Key: "budget", Val: Str(c.Budget)},
		{Key: "exp", Val: Int(c.Exp)}, {Key: "grant_digest", Val: Str(Base64urlEncode(c.GrantDigest[:]))},
		{Key: "iat", Val: Int(c.Iat)}, {Key: "iss", Val: Str(c.Iss)}, {Key: "jti", Val: Str(c.Jti)},
		{Key: "nbf", Val: Int(c.Nbf)}, {Key: "seq", Val: Int(c.Seq)}, {Key: "unit", Val: Str(c.Unit)}, {Key: "v", Val: Int(1)},
		{Key: "window_end", Val: Int(c.WindowEnd)}, {Key: "window_start", Val: Int(c.WindowStart)},
	}, &b)
	if err != nil || validateProducedBudgetWindow(protected, payload, b) != nil {
		return SigningInput{}, ErrInvalid
	}
	return SigningInput{Kind: KindBudgetWindow, Protected: protected, Payload: payload}, nil
}

// AssembleBudgetWindowCompact assembles and revalidates the compact from an external signature.
func AssembleBudgetWindowCompact(si SigningInput, signature []byte, bounds *Bounds) (compact string, err error) {
	defer closedResult(&err)
	if si.Kind != KindBudgetWindow {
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
	if _, err := decodeBudgetWindowParts(compact, b); err != nil {
		return "", ErrInvalid
	}
	return compact, nil
}

// DecodeBudgetWindow decodes bounded fields without evaluating the signature, window, or trust.
func DecodeBudgetWindow(compact string, bounds *Bounds) (decoded DecodedBudgetWindow, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return DecodedBudgetWindow{}, ErrInvalid
	}
	parts, err := decodeBudgetWindowParts(compact, b)
	if err != nil {
		return DecodedBudgetWindow{}, ErrInvalid
	}
	return DecodedBudgetWindow{Version: 1, AttestorKeyID: parts.KeyID, budgetWindowClaims: parts.Claims, Verification: DecodeVerificationNotEvaluated}, nil
}

// BudgetWindowDigest hashes exact profile-parseable compact bytes; it establishes no signature or trust.
func BudgetWindowDigest(compact string, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	if _, err := decodeBudgetWindowParts(compact, b); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte(compact)), nil
}

// BudgetWindowGrantDigest hashes the exact grant compact after framing
// validation only. It equals the raw ath of the grant's proofs in every major
// and never parses the grant.
func BudgetWindowGrantDigest(compact string, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || scanCompact(compact, b) != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte(compact)), nil
}

// VerifyBudgetWindow checks signature and window only: no draw comparison,
// ledger, key selection, or decision.
func VerifyBudgetWindow(compact string, expected ExpectedBudgetWindow) (facts BudgetWindowFacts, err error) {
	defer closedResult(&err)
	if expected.Bounds == nil {
		return BudgetWindowFacts{}, ErrInvalid
	}
	b, err := resolveBounds(expected.Bounds)
	if err != nil || validateExpectedBudgetWindow(expected, b) != nil {
		return BudgetWindowFacts{}, ErrInvalid
	}
	parts, err := decodeBudgetWindowParts(compact, b)
	if err != nil || parts.KeyID != expected.Attestor.KeyID {
		return BudgetWindowFacts{}, ErrInvalid
	}
	c := parts.Claims
	if c.Iss != expected.Issuer || c.Aud != expected.Audience || c.Budget != expected.Budget || c.Unit != expected.Unit ||
		subtle.ConstantTimeCompare(c.GrantDigest[:], expected.GrantDigest[:]) != 1 {
		return BudgetWindowFacts{}, ErrInvalid
	}
	key := expected.Attestor
	if c.Iat < key.ValidFrom || c.Nbf < key.ValidFrom || (!key.ValidBeforeUnbounded && c.Exp > key.ValidBefore) {
		return BudgetWindowFacts{}, ErrInvalid
	}
	if expected.Now < c.Nbf || expected.Now >= c.Exp || expected.Now-c.Iat > expected.MaxAge || c.Seq < expected.MinSeq {
		return BudgetWindowFacts{}, ErrInvalid
	}
	si := SigningInput{Kind: KindBudgetWindow, Protected: parts.Compact.Protected, Payload: parts.Compact.Payload}
	if verifyEd25519(key.PublicKey, signingInputMessage(si), parts.Compact.Signature) != nil {
		return BudgetWindowFacts{}, ErrInvalid
	}
	return BudgetWindowFacts{Version: 1, AttestorKeyID: parts.KeyID, AttestorKeyFingerprint: jwkThumbprintOfKey(key.PublicKey),
		budgetWindowClaims: c, Digest: sha256.Sum256([]byte(compact)),
		Verification: AttestationVerificationSignatureAndWindow, Trust: TrustNotEvaluated}, nil
}

// ErrExceeded is the single refusal of AllotmentHeadroom.
var ErrExceeded = budgetWindowExceeded{}

type budgetWindowExceeded struct{}

// Error returns the fixed value-free rejection label.
func (budgetWindowExceeded) Error() string { return "exceeded" }

// AllotmentHeadroom returns allot - draw when facts are complete verified facts
// and 0 <= draw <= allot; every other input returns ErrExceeded. It is not a
// decision: the host decides.
func AllotmentHeadroom(facts BudgetWindowFacts, draw int64) (int64, error) {
	if validateBudgetWindowFacts(facts, BoundsMaximum()) != nil || draw < 0 || draw > facts.Allot {
		return 0, ErrExceeded
	}
	return facts.Allot - draw, nil
}

// VerifyBudgetWindowSuccessor checks strict sequence order, nondecreasing
// issuance, and window partition between two facts of one lineage.
func VerifyBudgetWindowSuccessor(previous, next BudgetWindowFacts, bounds *Bounds) (err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || validateBudgetWindowFacts(previous, b) != nil || validateBudgetWindowFacts(next, b) != nil {
		return ErrInvalid
	}
	if previous.Iss != next.Iss || previous.Budget != next.Budget || previous.Unit != next.Unit {
		return ErrInvalid
	}
	sameWindow := previous.WindowStart == next.WindowStart && previous.WindowEnd == next.WindowEnd
	if next.Seq <= previous.Seq || next.Iat < previous.Iat || (!sameWindow && next.WindowStart < previous.WindowEnd) {
		return ErrInvalid
	}
	return nil
}

// BudgetWindowEquivocation is true only for two complete facts of one lineage
// with the same seq and different digests.
func BudgetWindowEquivocation(a, b BudgetWindowFacts) bool {
	maximum := BoundsMaximum()
	return validateBudgetWindowFacts(a, maximum) == nil && validateBudgetWindowFacts(b, maximum) == nil &&
		a.Iss == b.Iss && a.Budget == b.Budget && a.Seq == b.Seq && a.Digest != b.Digest
}

type decodedBudgetWindow struct {
	Compact compactParts
	KeyID   string
	Claims  budgetWindowClaims
}

func decodeBudgetWindowParts(compact string, b Bounds) (decodedBudgetWindow, error) {
	p, err := splitContentAssertionCompact(compact, b)
	if err != nil {
		return decodedBudgetWindow{}, ErrInvalid
	}
	kid, err := decodeSiblingHeader(p, b, budgetWindowType)
	if err != nil {
		return decodedBudgetWindow{}, ErrInvalid
	}
	claims, err := decodeBudgetWindowPayload(p, b)
	if err != nil || !validBudgetWindowClaims(kid, claims, b) {
		return decodedBudgetWindow{}, ErrInvalid
	}
	return decodedBudgetWindow{Compact: p, KeyID: kid, Claims: claims}, nil
}

func decodeBudgetWindowPayload(p compactParts, b Bounds) (budgetWindowClaims, error) {
	var out budgetWindowClaims
	v, err := JsonDecode(p.Payload, &b)
	if err != nil {
		return out, ErrInvalid
	}
	obj, ok := v.(Obj)
	if !ok || len(obj) != 14 {
		return out, ErrInvalid
	}
	strings := map[string]*string{"jti": &out.Jti, "iss": &out.Iss, "aud": &out.Aud, "budget": &out.Budget, "unit": &out.Unit}
	integers := map[string]*int64{"allot": &out.Allot, "seq": &out.Seq, "window_start": &out.WindowStart,
		"window_end": &out.WindowEnd, "iat": &out.Iat, "nbf": &out.Nbf, "exp": &out.Exp}
	seen := map[string]bool{}
	for _, m := range obj {
		if seen[m.Key] {
			return out, ErrInvalid
		}
		seen[m.Key] = true
		if target, ok := strings[m.Key]; ok {
			if *target, ok = contentString(m.Val); !ok {
				return out, ErrInvalid
			}
			continue
		}
		if target, ok := integers[m.Key]; ok {
			i, ok := m.Val.(Int)
			if !ok {
				return out, ErrInvalid
			}
			*target = int64(i)
			continue
		}
		switch m.Key {
		case "v":
			if i, ok := m.Val.(Int); !ok || i != 1 {
				return out, ErrInvalid
			}
		case "grant_digest":
			if out.GrantDigest, ok = contentDigestValue(m.Val); !ok {
				return out, ErrInvalid
			}
		default:
			return out, ErrInvalid
		}
	}
	if len(seen) != 14 {
		return out, ErrInvalid
	}
	canonical, err := JcsEncode(obj, &b)
	if err != nil || string(canonical) != string(p.Payload) {
		return out, ErrInvalid
	}
	return out, nil
}

func validateProducedBudgetWindow(protected, payload []byte, b Bounds) error {
	if len(protected) > b.DecodedSegmentBytes || len(payload) > b.DecodedSegmentBytes || b.SignatureBytes > b.DecodedSegmentBytes {
		return ErrInvalid
	}
	p := compactParts{Protected: protected, Payload: payload}
	kid, err := decodeSiblingHeader(p, b, budgetWindowType)
	if err != nil {
		return ErrInvalid
	}
	claims, err := decodeBudgetWindowPayload(p, b)
	if err != nil || !validBudgetWindowClaims(kid, claims, b) {
		return ErrInvalid
	}
	projected := len(Base64urlEncode(protected)) + len(Base64urlEncode(payload)) + len(Base64urlEncode(make([]byte, b.SignatureBytes))) + 2
	if projected > b.CompactBytes || projected > b.AnchorBytes {
		return ErrInvalid
	}
	return nil
}

func validateExpectedBudgetWindow(e ExpectedBudgetWindow, b Bounds) error {
	m := int64(b.IntegerMagnitude)
	key := e.Attestor
	if !validKid(key.KeyID, b.KidBytes) || len(key.PublicKey) != b.PublicKeyBytes || key.ValidFrom > m || key.ValidFrom < -m {
		return ErrInvalid
	}
	if !key.ValidBeforeUnbounded && (key.ValidBefore > m || key.ValidBefore < -m || key.ValidBefore <= key.ValidFrom) {
		return ErrInvalid
	}
	for _, s := range []string{e.Issuer, e.Audience, e.Budget, e.Unit} {
		if !validRoleAttestationStringOrURI(s, b.IdentifierBytes) {
			return ErrInvalid
		}
	}
	if !budgetMagnitude(e.MinSeq, m) || !budgetMagnitude(e.MaxAge, m) || !budgetMagnitude(e.Now, m) {
		return ErrInvalid
	}
	return nil
}

func validateBudgetWindowFacts(f BudgetWindowFacts, b Bounds) error {
	if f.Version != 1 || f.Verification != AttestationVerificationSignatureAndWindow || f.Trust != TrustNotEvaluated ||
		!validBudgetWindowClaims(f.AttestorKeyID, f.budgetWindowClaims, b) {
		return ErrInvalid
	}
	return nil
}
