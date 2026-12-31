package verifier

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
)

// BudgetAssertion is a canonical root-signed ceiling and cumulative spent total.
type BudgetAssertion struct {
	KeyID, Jti, Iss, Aud                         string
	GrantDigest                                  [32]byte
	Currency                                     string
	Cap, Spent, Seq, WindowStart, WindowEnd, Iat int64
}

// String returns the fixed redacted diagnostic for BudgetAssertion.
func (BudgetAssertion) String() string { return "BudgetAssertion(<redacted>)" }

// GoString returns the fixed redacted diagnostic for BudgetAssertion.
func (BudgetAssertion) GoString() string { return "BudgetAssertion(<redacted>)" }

// DecodedBudgetAssertion carries no evaluated trust.
type DecodedBudgetAssertion struct {
	BudgetAssertion
	Version      int
	Verification DecodeStatus
}

// String returns the fixed redacted diagnostic for DecodedBudgetAssertion.
func (DecodedBudgetAssertion) String() string { return "DecodedBudgetAssertion(<redacted>)" }

// GoString returns the fixed redacted diagnostic for DecodedBudgetAssertion.
func (DecodedBudgetAssertion) GoString() string { return "DecodedBudgetAssertion(<redacted>)" }

// BudgetAssertionExpected supplies trusted roots, exact context, time and floor.
type BudgetAssertionExpected struct {
	RootKeys         HistoricalKeyChain
	Issuer, Audience string
	MinSeq, Now      int64
	Bounds           *Bounds
}

// BudgetAssertionFacts contains identifiers, times and digests only.
type BudgetAssertionFacts struct {
	Version                          int
	KeyID                            string
	KeyFingerprint                   [32]byte
	Jti, Iss, Aud                    string
	GrantDigest                      [32]byte
	Seq, WindowStart, WindowEnd, Iat int64
	Digest                           [32]byte
	Verification                     AttestationVerification
	Trust                            Trust
}

// String returns the fixed redacted diagnostic for BudgetAssertionFacts.
func (BudgetAssertionFacts) String() string { return "BudgetAssertionFacts(<redacted>)" }

// GoString returns the fixed redacted diagnostic for BudgetAssertionFacts.
func (BudgetAssertionFacts) GoString() string { return "BudgetAssertionFacts(<redacted>)" }
func validBudgetAssertion(a BudgetAssertion, b Bounds) bool {
	if !validKid(a.KeyID, b.KidBytes) || !validStringOrURI(a.Jti, b.IdentifierBytes) || !validStringOrURI(a.Iss, b.IdentifierBytes) || !validStringOrURI(a.Aud, b.IdentifierBytes) || a.GrantDigest == [32]byte{} || len(a.Currency) != 3 {
		return false
	}
	for _, c := range []byte(a.Currency) {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	for _, n := range []int64{a.Cap, a.Spent, a.Seq, a.WindowStart, a.WindowEnd, a.Iat} {
		if n < 0 || n > int64(b.IntegerMagnitude) {
			return false
		}
	}
	return a.Spent <= a.Cap && a.Seq >= 1 && a.WindowStart < a.WindowEnd && a.Iat < a.WindowEnd
}
func parseBudgetAssertion(compact string, b Bounds) (compactParts, BudgetAssertion, error) {
	fail := func() (compactParts, BudgetAssertion, error) { return compactParts{}, BudgetAssertion{}, ErrInvalid }
	if len(compact) > b.AnchorBytes {
		return fail()
	}
	parts, e := splitCompact(compact, b)
	if e != nil {
		return fail()
	}
	kid, e := decodeSiblingHeader(parts, b, "ba+budget-assertion")
	if e != nil {
		return fail()
	}
	hv, e := JsonDecode(parts.Protected, &b)
	if e != nil {
		return fail()
	}
	hb, e := JcsEncode(hv, &b)
	if e != nil || !bytes.Equal(hb, parts.Protected) {
		return fail()
	}
	pv, e := JsonDecode(parts.Payload, &b)
	if e != nil {
		return fail()
	}
	p, ok := pv.(Obj)
	if !ok || len(p) != 12 {
		return fail()
	}
	pb, e := JcsEncode(p, &b)
	if e != nil || !bytes.Equal(pb, parts.Payload) {
		return fail()
	}
	a := BudgetAssertion{KeyID: kid}
	for _, m := range p {
		switch m.Key {
		case "v":
			if m.Val != Int(2) {
				return fail()
			}
		case "jti", "iss", "aud", "cur", "digest":
			value, ok := m.Val.(Str)
			if !ok {
				return fail()
			}
			switch m.Key {
			case "jti":
				a.Jti = string(value)
			case "iss":
				a.Iss = string(value)
			case "aud":
				a.Aud = string(value)
			case "cur":
				a.Currency = string(value)
			case "digest":
				d, ok := canonicalDigestString(string(value))
				if !ok {
					return fail()
				}
				a.GrantDigest = d
			}
		case "cap", "spent", "seq", "window_start", "window_end", "iat":
			value, ok := m.Val.(Int)
			if !ok {
				return fail()
			}
			switch m.Key {
			case "cap":
				a.Cap = int64(value)
			case "spent":
				a.Spent = int64(value)
			case "seq":
				a.Seq = int64(value)
			case "window_start":
				a.WindowStart = int64(value)
			case "window_end":
				a.WindowEnd = int64(value)
			case "iat":
				a.Iat = int64(value)
			}
		default:
			return fail()
		}
	}
	if !validBudgetAssertion(a, b) {
		return fail()
	}
	return parts, a, nil
}

// DecodeBudgetAssertion validates canonical bytes without evaluating trust.
func DecodeBudgetAssertion(compact string, bounds *Bounds) (d DecodedBudgetAssertion, err error) {
	defer closedResult(&err)
	b, e := resolveBounds(bounds)
	if e != nil {
		return d, ErrInvalid
	}
	_, a, e := parseBudgetAssertion(compact, b)
	if e != nil {
		return d, ErrInvalid
	}
	return DecodedBudgetAssertion{BudgetAssertion: a, Version: 2, Verification: DecodeVerificationNotEvaluated}, nil
}
func validateBudgetAssertionExpected(e BudgetAssertionExpected, b Bounds) bool {
	if !validStringOrURI(e.Issuer, b.IdentifierBytes) || !validStringOrURI(e.Audience, b.IdentifierBytes) || e.MinSeq < 0 || e.MinSeq > int64(b.IntegerMagnitude) || len(e.RootKeys) < 1 || len(e.RootKeys) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, k := range e.RootKeys {
		if seen[k.KeyID] || !validHistoricalKey(k, b) || !validKid(k.KeyID, b.KidBytes) || !AcceptablePublicKey(k.PublicKey) {
			return false
		}
		seen[k.KeyID] = true
	}
	return true
}
func budgetRootKey(keys HistoricalKeyChain, kid string) (HistoricalPublicKey, error) {
	for _, k := range keys {
		if k.KeyID == kid {
			return k, nil
		}
	}
	return HistoricalPublicKey{}, ErrInvalid
}
func budgetRootGrant(compact string, b Bounds) (GrantDecoded, error) {
	g, e := successor.DecodeGrant(compact, &b)
	if e == nil {
		return g, nil
	}
	o, e := DecodeOfflineGrant(compact, &b)
	if e != nil {
		return GrantDecoded{}, ErrInvalid
	}
	return o.Grant, nil
}

// VerifyBudgetAssertion checks a root grant and the exact assertion bindings.
func VerifyBudgetAssertion(compact, grantCompact string, expected BudgetAssertionExpected) (facts BudgetAssertionFacts, err error) {
	defer closedResult(&err)
	b, e := resolveBounds(expected.Bounds)
	if e != nil || !validateBudgetAssertionExpected(expected, b) {
		return facts, ErrInvalid
	}
	_, _, e = parseBudgetAssertion(compact, b)
	if e != nil {
		return facts, ErrInvalid
	}
	g, e := budgetRootGrant(grantCompact, b)
	if e != nil {
		return facts, ErrInvalid
	}
	root, e := budgetRootKey(expected.RootKeys, g.KeyID)
	if e != nil {
		return facts, ErrInvalid
	}
	gp, e := splitCompact(grantCompact, b)
	if e != nil || verifyEd25519(root.PublicKey, signingInputMessage(SigningInput{Protected: gp.Protected, Payload: gp.Payload}), gp.Signature) != nil {
		return facts, ErrInvalid
	}
	return verifyBudgetBound(compact, grantCompact, g, expected, b)
}

// BudgetAssertionSigningInput accepts public data and returns exact signing bytes.
func BudgetAssertionSigningInput(a BudgetAssertion, bounds *Bounds) (si SigningInput, err error) {
	defer closedResult(&err)
	b, e := resolveBounds(bounds)
	if e != nil || !validBudgetAssertion(a, b) {
		return si, ErrInvalid
	}
	h := Obj{{"alg", Str("EdDSA")}, {"kid", Str(a.KeyID)}, {"typ", Str("ba+budget-assertion")}}
	p := Obj{{"v", Int(2)}, {"iss", Str(a.Iss)}, {"jti", Str(a.Jti)}, {"aud", Str(a.Aud)}, {"iat", Int(a.Iat)}, {"seq", Int(a.Seq)}, {"window_start", Int(a.WindowStart)}, {"window_end", Int(a.WindowEnd)}, {"digest", Str(Base64urlEncode(a.GrantDigest[:]))}, {"cur", Str(a.Currency)}, {"cap", Int(a.Cap)}, {"spent", Int(a.Spent)}}
	hb, e := JcsEncode(h, &b)
	if e != nil {
		return si, ErrInvalid
	}
	pb, e := JcsEncode(p, &b)
	if e != nil {
		return si, ErrInvalid
	}
	if _, e = JsonDecode(hb, &b); e != nil {
		return si, ErrInvalid
	}
	if _, e = JsonDecode(pb, &b); e != nil {
		return si, ErrInvalid
	}
	if len(hb) > b.DecodedSegmentBytes || len(pb) > b.DecodedSegmentBytes || len(Base64urlEncode(hb)) > b.EncodedSegmentBytes || len(Base64urlEncode(pb)) > b.EncodedSegmentBytes {
		return si, ErrInvalid
	}
	if len(Base64urlEncode(hb))+len(Base64urlEncode(pb))+88 > b.CompactBytes || len(Base64urlEncode(hb))+len(Base64urlEncode(pb))+88 > b.AnchorBytes {
		return si, ErrInvalid
	}
	return SigningInput{Kind: Kind("budget_assertion"), Protected: hb, Payload: pb}, nil
}

// AssembleBudgetAssertion accepts only this profile and canonical signature bytes.
func AssembleBudgetAssertion(si SigningInput, signature []byte, bounds *Bounds) (wire string, err error) {
	defer closedResult(&err)
	if si.Kind != Kind("budget_assertion") || !signatureGate(signature) {
		return "", ErrInvalid
	}
	wire = Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(signature)
	if _, e := DecodeBudgetAssertion(wire, bounds); e != nil {
		return "", ErrInvalid
	}
	return wire, nil
}

// BudgetAssertionHeadroom narrows a verified amount; every refusal is ErrExceeded.
func BudgetAssertionHeadroom(compact string, f BudgetAssertionFacts, amount int64) (int64, error) {
	b := BoundsMaximum()
	if len(compact) > b.CompactBytes || len(compact) > b.AnchorBytes || f.Version != 2 || f.Verification != AttestationVerificationSignatureAndWindow || f.Trust != TrustNotEvaluated || f.Digest == [32]byte{} || f.GrantDigest == [32]byte{} || f.KeyFingerprint == [32]byte{} || !validKid(f.KeyID, b.KidBytes) || !validStringOrURI(f.Jti, b.IdentifierBytes) || !validStringOrURI(f.Iss, b.IdentifierBytes) || !validStringOrURI(f.Aud, b.IdentifierBytes) || f.Seq < 1 || f.Seq > int64(b.IntegerMagnitude) || f.WindowStart < 0 || f.WindowStart >= f.WindowEnd || f.WindowEnd > int64(b.IntegerMagnitude) || f.Iat < 0 || f.Iat >= f.WindowEnd || amount < 0 {
		return 0, ErrExceeded
	}
	digest := sha256.Sum256([]byte(compact))
	if subtle.ConstantTimeCompare(digest[:], f.Digest[:]) != 1 {
		return 0, ErrExceeded
	}
	_, a, e := parseBudgetAssertion(compact, b)
	if e != nil {
		return 0, ErrExceeded
	}
	available := a.Cap - a.Spent
	if amount > available {
		return 0, ErrExceeded
	}
	return available - amount, nil
}

func verifyBudgetBound(compact, grantCompact string, g GrantDecoded, expected BudgetAssertionExpected, b Bounds) (facts BudgetAssertionFacts, err error) {
	parts, a, e := parseBudgetAssertion(compact, b)
	if e != nil {
		return facts, ErrInvalid
	}
	key, e := budgetRootKey(expected.RootKeys, a.KeyID)
	if e != nil || !keyCovers(key, a.Iat) {
		return facts, ErrInvalid
	}
	digest := sha256.Sum256([]byte(grantCompact))
	if subtle.ConstantTimeCompare(digest[:], a.GrantDigest[:]) != 1 || a.Iss != expected.Issuer || a.Iss != g.Issuer || a.Aud != expected.Audience || a.WindowEnd > g.ExpiresAt || a.WindowStart > expected.Now || expected.Now >= a.WindowEnd || a.Seq < expected.MinSeq {
		return facts, ErrInvalid
	}
	audience := false
	for _, v := range g.Audiences {
		if v == a.Aud {
			audience = true
		}
	}
	if !audience || verifyEd25519(key.PublicKey, signingInputMessage(SigningInput{Protected: parts.Protected, Payload: parts.Payload}), parts.Signature) != nil {
		return facts, ErrInvalid
	}
	fp, e := PublicKeyThumbprintRaw(key.PublicKey, &b)
	if e != nil {
		return facts, ErrInvalid
	}
	return BudgetAssertionFacts{Version: 2, KeyID: a.KeyID, KeyFingerprint: fp, Jti: a.Jti, Iss: a.Iss, Aud: a.Aud, GrantDigest: a.GrantDigest, Seq: a.Seq, WindowStart: a.WindowStart, WindowEnd: a.WindowEnd, Iat: a.Iat, Digest: sha256.Sum256([]byte(compact)), Verification: AttestationVerificationSignatureAndWindow, Trust: TrustNotEvaluated}, nil
}

// BudgetAssertionLink binds a parent assertion and its signed successor.
type BudgetAssertionLink struct{ ParentAssertion, ParentGrant, ChildAssertion, ChildGrant string }

// BudgetAssertionExpectedLink supplies explicit expected context for both assertion links.
type BudgetAssertionExpectedLink struct {
	RootKeys                       HistoricalKeyChain
	Issuer, Audience               string
	ParentMinSeq, ChildMinSeq, Now int64
	Bounds                         *Bounds
}

// BudgetAssertionLinkFacts contains the independently verified parent and child facts.
type BudgetAssertionLinkFacts struct{ Parent, Child BudgetAssertionFacts }

// VerifyBudgetAssertionLink verifies both signed assertions and their closed successor relationship.
func VerifyBudgetAssertionLink(link BudgetAssertionLink, e BudgetAssertionExpectedLink) (facts BudgetAssertionLinkFacts, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(e.Bounds)
	if err != nil {
		return facts, ErrInvalid
	}
	pe := BudgetAssertionExpected{RootKeys: e.RootKeys, Issuer: e.Issuer, Audience: e.Audience, MinSeq: e.ParentMinSeq, Now: e.Now, Bounds: &b}
	ce := pe
	ce.MinSeq = e.ChildMinSeq
	if !validateBudgetAssertionExpected(pe, b) || !validateBudgetAssertionExpected(ce, b) || e.ChildMinSeq < e.ParentMinSeq {
		return facts, ErrInvalid
	}
	parent, err := budgetRootGrant(link.ParentGrant, b)
	if err != nil {
		d, x := DecodeDelegatedGrant(link.ParentGrant, &b)
		if x != nil {
			return facts, ErrInvalid
		}
		parent = d.Grant
	}
	child, err := DecodeDelegatedGrant(link.ChildGrant, &b)
	if err != nil || child.ParentDigest != sha256.Sum256([]byte(link.ParentGrant)) {
		return facts, ErrInvalid
	}
	pf, err := verifyBudgetBound(link.ParentAssertion, link.ParentGrant, parent, pe, b)
	if err != nil {
		return facts, ErrInvalid
	}
	cf, err := verifyBudgetBound(link.ChildAssertion, link.ChildGrant, child.Grant, ce, b)
	if err != nil {
		return facts, ErrInvalid
	}
	_, pa, err := parseBudgetAssertion(link.ParentAssertion, b)
	if err != nil {
		return facts, ErrInvalid
	}
	_, ca, err := parseBudgetAssertion(link.ChildAssertion, b)
	if err != nil || ca.WindowStart < pa.WindowStart || ca.WindowEnd > pa.WindowEnd || ca.Cap > pa.Cap || ca.Cap-ca.Spent > pa.Cap-pa.Spent || ca.Currency != pa.Currency {
		return facts, ErrInvalid
	}
	return BudgetAssertionLinkFacts{pf, cf}, nil
}

// String returns the fixed redacted diagnostic for BudgetAssertionLinkFacts.
func (BudgetAssertionLinkFacts) String() string { return "BudgetAssertionLinkFacts(<redacted>)" }

// GoString returns the fixed redacted diagnostic for BudgetAssertionLinkFacts.
func (BudgetAssertionLinkFacts) GoString() string { return "BudgetAssertionLinkFacts(<redacted>)" }
