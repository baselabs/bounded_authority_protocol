package verifier

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
)

// OfflineLimits are signed ceilings evaluated by host policy.
type OfflineLimits struct {
	Count     int64
	Currency  string
	Value     int64
	WindowEnd int64
	Freshness int64
}

// String returns the fixed redacted diagnostic for OfflineLimits.
func (OfflineLimits) String() string { return "OfflineLimits(<redacted>)" }

// GoString returns the fixed redacted diagnostic for OfflineLimits.
func (OfflineLimits) GoString() string { return "OfflineLimits(<redacted>)" }

// OfflinePathEntry identifies one verified link's signed cnt and max ceilings.
type OfflinePathEntry struct {
	Digest [32]byte
	Count  int64
	Value  int64
}

// String returns the fixed redacted diagnostic for OfflinePathEntry.
func (OfflinePathEntry) String() string { return "OfflinePathEntry(<redacted>)" }

// GoString returns the fixed redacted diagnostic for OfflinePathEntry.
func (OfflinePathEntry) GoString() string { return "OfflinePathEntry(<redacted>)" }

// OfflineGrantInput wraps the existing major-2 producer input.
type OfflineGrantInput struct {
	Grant  Grant
	Limits OfflineLimits
}

// OfflineGrantDecoded has no evaluated trust.
type OfflineGrantDecoded struct {
	Grant  GrantDecoded
	Limits OfflineLimits
}

// String returns the fixed redacted diagnostic for OfflineGrantDecoded.
func (OfflineGrantDecoded) String() string { return "OfflineGrantDecoded(<redacted>)" }

// OfflineGrantFacts wraps non-authorizing grant facts without limit values.
type OfflineGrantFacts struct {
	Grant     GrantFacts
	WindowEnd int64
}

// String returns the fixed redacted diagnostic for OfflineGrantFacts.
func (OfflineGrantFacts) String() string { return "OfflineGrantFacts(<redacted>)" }

// GoString returns the fixed redacted diagnostic for OfflineGrantFacts.
func (OfflineGrantFacts) GoString() string { return "OfflineGrantFacts(<redacted>)" }

// OfflineEnvelopeFacts wraps non-authorizing holder proof facts.
type OfflineEnvelopeFacts struct {
	Envelope    EnvelopeFacts
	WindowEnd   int64
	OfflinePath []OfflinePathEntry
}

// String returns the fixed redacted diagnostic for OfflineEnvelopeFacts.
func (OfflineEnvelopeFacts) String() string { return "OfflineEnvelopeFacts(<redacted>)" }

// GoString returns the fixed redacted diagnostic for OfflineEnvelopeFacts.
func (OfflineEnvelopeFacts) GoString() string { return "OfflineEnvelopeFacts(<redacted>)" }

func offlineGrantParts(parts compactParts, b Bounds) (compactParts, OfflineLimits, error) {
	fail := func() (compactParts, OfflineLimits, error) { return compactParts{}, OfflineLimits{}, ErrInvalid }
	hv, e := JsonDecode(parts.Protected, &b)
	if e != nil {
		return fail()
	}
	h, ok := hv.(Obj)
	if !ok || len(h) != 3 {
		return fail()
	}
	pv, e := JsonDecode(parts.Payload, &b)
	if e != nil {
		return fail()
	}
	p, ok := pv.(Obj)
	if !ok || len(p) != 10 {
		return fail()
	}
	hc, e := JcsEncode(h, &b)
	if e != nil || !bytes.Equal(hc, parts.Protected) {
		return fail()
	}
	pc, e := JcsEncode(p, &b)
	if e != nil || !bytes.Equal(pc, parts.Payload) {
		return fail()
	}
	standardHeader := make(Obj, 0, 3)
	found := false
	for _, m := range h {
		if m.Key == "typ" {
			if m.Val != Str("ba+cap-offline") {
				return fail()
			}
			m.Val = Str("ba+cap")
			found = true
		}
		standardHeader = append(standardHeader, m)
	}
	if !found {
		return fail()
	}
	standardPayload := make(Obj, 0, 9)
	var limitsObj Obj
	for _, m := range p {
		if m.Key == "ba_offline" {
			limitsObj, ok = m.Val.(Obj)
			if !ok || len(limitsObj) != 5 {
				return fail()
			}
		} else {
			standardPayload = append(standardPayload, m)
		}
	}
	if len(limitsObj) != 5 {
		return fail()
	}
	l := OfflineLimits{}
	for _, m := range limitsObj {
		switch m.Key {
		case "cur":
			v, ok := m.Val.(Str)
			if !ok {
				return fail()
			}
			l.Currency = string(v)
		case "cnt", "max", "win", "fresh":
			v, ok := m.Val.(Int)
			if !ok {
				return fail()
			}
			switch m.Key {
			case "cnt":
				l.Count = int64(v)
			case "max":
				l.Value = int64(v)
			case "win":
				l.WindowEnd = int64(v)
			case "fresh":
				l.Freshness = int64(v)
			}
		default:
			return fail()
		}
	}
	if len(l.Currency) != 3 {
		return fail()
	}
	for _, c := range []byte(l.Currency) {
		if c < 'A' || c > 'Z' {
			return fail()
		}
	}
	for _, v := range []int64{l.Count, l.Value, l.Freshness} {
		if v < 1 || v > int64(b.IntegerMagnitude) {
			return fail()
		}
	}
	normalized := parts
	normalized.Protected, e = JcsEncode(standardHeader, &b)
	if e != nil {
		return fail()
	}
	normalized.Payload, e = JcsEncode(standardPayload, &b)
	if e != nil {
		return fail()
	}
	if _, e = decodeGrantHeader(normalized, b); e != nil {
		return fail()
	}
	claims, e := successor.decodeGrantPayload(normalized, b)
	if e != nil {
		return fail()
	}
	if l.WindowEnd <= claims.IssuedAt || l.WindowEnd > claims.ExpiresAt {
		return fail()
	}
	exposure := new(big.Int).Mul(big.NewInt(l.Count), big.NewInt(l.Value))
	exposure.Mul(exposure, big.NewInt(int64(len(claims.Audiences))))
	if exposure.Cmp(big.NewInt(9223372036854775807)) > 0 {
		return fail()
	}
	return normalized, l, nil
}

// DecodeOfflineGrant accepts only canonical offline sibling bytes.
func DecodeOfflineGrant(compact string, bounds *Bounds) (d OfflineGrantDecoded, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return d, ErrInvalid
	}
	p, err := splitCompact(compact, b)
	if err != nil {
		return d, ErrInvalid
	}
	p, l, err := offlineGrantParts(p, b)
	if err != nil {
		return d, ErrInvalid
	}
	standard := Base64urlEncode(p.Protected) + "." + Base64urlEncode(p.Payload) + "." + Base64urlEncode(p.Signature)
	g, err := successor.DecodeGrant(standard, &b)
	if err != nil {
		return d, ErrInvalid
	}
	return OfflineGrantDecoded{g, l}, nil
}

// VerifyOfflineGrant checks the exact received signature and expected context.
func VerifyOfflineGrant(compact string, trusted TrustedIssuer, expected ExpectedGrant) (f OfflineGrantFacts, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(expected.Bounds)
	if err != nil {
		return f, ErrInvalid
	}
	_, gf, err := successor.verifyGrantCore(compact, trusted, expected, b, true)
	if err != nil {
		return f, ErrInvalid
	}
	d, err := DecodeOfflineGrant(compact, &b)
	if err != nil {
		return f, ErrInvalid
	}
	return OfflineGrantFacts{gf, d.Limits.WindowEnd}, nil
}

// CheckOfflineEnvelope binds a standard holder proof to exact offline bytes.
func CheckOfflineEnvelope(credentials Credentials, expected ExpectedRequest) (f OfflineEnvelopeFacts, err error) {
	defer closedResult(&err)
	gf, err := successor.checkEnvelopeFor(credentials, expected, proofProfileStandard, nil, true)
	if err != nil {
		return f, ErrInvalid
	}
	d, err := DecodeOfflineGrant(credentials.Grant, expected.Bounds)
	if err != nil {
		return f, ErrInvalid
	}
	return OfflineEnvelopeFacts{gf, d.Limits.WindowEnd, []OfflinePathEntry{{sha256.Sum256([]byte(credentials.Grant)), d.Limits.Count, d.Limits.Value}}}, nil
}

// OfflineGrantSigningInput emits canonical bytes without accepting a signing key.
func OfflineGrantSigningInput(g OfflineGrantInput, bounds *Bounds) (s SigningInput, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return s, ErrInvalid
	}
	si, err := successor.GrantSigningInput(g.Grant, &b)
	if err != nil {
		return s, ErrInvalid
	}
	hv, err := JsonDecode(si.Protected, &b)
	if err != nil {
		return s, ErrInvalid
	}
	pv, err := JsonDecode(si.Payload, &b)
	if err != nil {
		return s, ErrInvalid
	}
	h := hv.(Obj)
	p := pv.(Obj)
	for i, m := range h {
		if m.Key == "typ" {
			h[i].Val = Str("ba+cap-offline")
		}
	}
	l := g.Limits
	p = append(p, Member{"ba_offline", Obj{{"cnt", Int(l.Count)}, {"cur", Str(l.Currency)}, {"fresh", Int(l.Freshness)}, {"max", Int(l.Value)}, {"win", Int(l.WindowEnd)}}})
	hb, err := JcsEncode(h, &b)
	if err != nil {
		return s, ErrInvalid
	}
	pb, err := JcsEncode(p, &b)
	if err != nil {
		return s, ErrInvalid
	}
	_, _, err = offlineGrantParts(compactParts{Protected: hb, Payload: pb}, b)
	if err != nil {
		return s, ErrInvalid
	}
	if len(hb) > b.DecodedSegmentBytes || len(pb) > b.DecodedSegmentBytes || len(Base64urlEncode(hb)) > b.EncodedSegmentBytes || len(Base64urlEncode(pb)) > b.EncodedSegmentBytes || len(Base64urlEncode(hb))+len(Base64urlEncode(pb))+88 > b.CompactBytes {
		return s, ErrInvalid
	}
	return SigningInput{Kind: Kind("offline_grant"), Protected: hb, Payload: pb}, nil
}

// AssembleOfflineGrant refuses other kinds and noncanonical Ed25519 signatures.
func AssembleOfflineGrant(si SigningInput, signature []byte, bounds *Bounds) (out string, err error) {
	defer closedResult(&err)
	if si.Kind != Kind("offline_grant") || !signatureGate(signature) {
		return "", ErrInvalid
	}
	b, err := resolveBounds(bounds)
	if err != nil {
		return "", ErrInvalid
	}
	out = Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(signature)
	_, err = DecodeOfflineGrant(out, &b)
	if err != nil {
		return "", ErrInvalid
	}
	return out, nil
}

// OfflineGrantKeyLocator is untrusted routing data only.
func OfflineGrantKeyLocator(compact string, bounds *Bounds) (key KeyLocator, err error) {
	d, err := DecodeOfflineGrant(compact, bounds)
	if err != nil {
		return key, ErrInvalid
	}
	return KeyLocator{KeyID: d.Grant.KeyID, Trust: TrustNotEvaluated}, nil
}

var _ fmt.Stringer = OfflineLimits{}
